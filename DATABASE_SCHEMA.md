# SHADOW – Database Schema

**Project:** SHADOW – Security Assessment Platform  
**Database:** MongoDB Atlas  
**Location:** `D:\SHADOW`

## Overview

SHADOW uses MongoDB Atlas as its cloud database. All data is stored in collections within the `shadow_db` database (configurable via `MONGODB_DB_NAME` environment variable).

## Collections

### 1. users

Stores user account information.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `username` | String | Yes | Username (1-50 chars) |
| `email` | String | Yes | Email address (unique) |
| `hashed_password` | String | Yes | Argon2 hash |
| `role` | String | No | "user", "analyst", or "admin" (default: "user") |
| `is_active` | Boolean | No | Account active status (default: true) |
| `created_at` | DateTime | Yes | Account creation timestamp |

**Indexes:**
- `email`: unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0e1"),
  "username": "johndoe",
  "email": "john@example.com",
  "hashed_password": "$argon2id$v=19$m=65536,t=3,p=4$...",
  "role": "user",
  "is_active": true,
  "created_at": "2026-01-15T10:30:00Z"
}
```

### 2. targets

Stores registered assessment targets.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `host` | String | Yes | Target hostname or IP |
| `port` | Integer | Yes | Target port (1-65535) |
| `protocol` | String | Yes | "http" or "https" |
| `description` | String | No | Target description |
| `owner_id` | String | Yes | User ID who owns the target |
| `created_at` | DateTime | Yes | Creation timestamp |
| `updated_at` | DateTime | Yes | Last update timestamp |

**Indexes:**
- `owner_id`: non-unique
- `host`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0e2"),
  "host": "127.0.0.1",
  "port": 443,
  "protocol": "https",
  "description": "Local development server",
  "owner_id": "64a1b2c3d4e5f6a7b8c9d0e1",
  "created_at": "2026-01-15T10:30:00Z",
  "updated_at": "2026-01-15T10:30:00Z"
}
```

### 3. assessments

Stores security assessment records.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `target_id` | String | Yes | Reference to target |
| `owner_id` | String | Yes | User ID who owns the assessment |
| `status` | String | Yes | "pending", "running", "completed", "failed", "cancelled" |
| `created_at` | DateTime | Yes | Creation timestamp |
| `started_at` | DateTime | No | Assessment start timestamp |
| `completed_at` | DateTime | No | Assessment completion timestamp |
| `error_message` | String | No | Error message if failed |
| `findings_count` | Integer | No | Number of findings (default: 0) |

**Indexes:**
- `owner_id`: non-unique
- `target_id`: non-unique
- `status`: non-unique
- `created_at`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0e3"),
  "target_id": "64a1b2c3d4e5f6a7b8c9d0e2",
  "owner_id": "64a1b2c3d4e5f6a7b8c9d0e1",
  "status": "completed",
  "created_at": "2026-01-15T10:35:00Z",
  "started_at": "2026-01-15T10:35:05Z",
  "completed_at": "2026-01-15T10:37:30Z",
  "error_message": null,
  "findings_count": 5
}
```

### 4. findings

Stores vulnerability findings from assessments.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `assessment_id` | String | Yes | Reference to assessment |
| `title` | String | Yes | Finding title |
| `description` | String | Yes | Finding description |
| `severity` | String | Yes | "info", "low", "medium", "high", "critical" |
| `evidence` | String | Yes | Finding evidence |
| `remediation` | String | Yes | Remediation recommendation |
| `timestamp` | DateTime | Yes | Finding timestamp |

**Indexes:**
- `assessment_id`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0e4"),
  "assessment_id": "64a1b2c3d4e5f6a7b8c9d0e3",
  "title": "Missing Content-Security-Policy Header",
  "description": "The HTTP response does not include a Content-Security-Policy header...",
  "severity": "medium",
  "evidence": "Header 'Content-Security-Policy' is absent.",
  "remediation": "Add a Content-Security-Policy header...",
  "timestamp": "2026-01-15T10:36:00Z"
}
```

### 5. vuln_evidence

Stores evidence for vulnerability findings.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `vulnerability_id` | String | Yes | Reference to vulnerability |
| `description` | String | Yes | Evidence description |
| `raw_value` | String | No | Raw evidence value (redacted) |
| `redacted` | Boolean | Yes | Whether evidence is redacted |
| `location` | String | No | Evidence location |
| `created_at` | DateTime | Yes | Creation timestamp |

**Indexes:**
- `vulnerability_id`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0e5"),
  "vulnerability_id": "64a1b2c3d4e5f6a7b8c9d0e4",
  "description": "HTTP response headers",
  "raw_value": "",
  "redacted": true,
  "location": "headers",
  "created_at": "2026-01-15T10:36:00Z"
}
```

### 6. recon_results

Stores reconnaissance scan results.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `target` | String | Yes | Target host |
| `ip_address` | String | No | Resolved IP address |
| `dns_records` | Array | No | DNS record objects |
| `ssl_certificate` | Object | No | SSL certificate details |
| `web_technologies` | Array | No | Detected web technologies |
| `http_status` | Integer | No | HTTP status code |
| `http_status_category` | String | No | Status category |
| `security_headers` | Object | No | Present security headers |
| `missing_security_headers` | Array | No | Missing headers |
| `findings` | Array | No | Security findings |
| `owner_id` | String | Yes | User ID |
| `created_at` | DateTime | Yes | Creation timestamp |

**Indexes:**
- `owner_id`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0e6"),
  "target": "127.0.0.1",
  "ip_address": "127.0.0.1",
  "dns_records": [],
  "ssl_certificate": {
    "domain": "127.0.0.1",
    "issuer": "localhost",
    "subject": "localhost",
    "expiration_date": "2027-01-01T00:00:00Z",
    "is_valid": true,
    "days_until_expiry": 365
  },
  "web_technologies": [
    {
      "name": "Nginx",
      "version": "1.24.0",
      "confidence": 1.0,
      "evidence": "Matched 'nginx' in response metadata"
    }
  ],
  "http_status": 200,
  "http_status_category": "success",
  "security_headers": {},
  "missing_security_headers": [
    "content-security-policy",
    "strict-transport-security"
  ],
  "findings": [
    {
      "title": "Missing Content-Security-Policy Header",
      "description": "...",
      "severity": "medium",
      "evidence": "...",
      "remediation": "..."
    }
  ],
  "owner_id": "64a1b2c3d4e5f6a7b8c9d0e1",
  "created_at": "2026-01-15T10:40:00Z"
}
```

### 7. assets

Stores asset inventory items.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `name` | String | Yes | Asset name |
| `asset_type` | String | Yes | "domain", "ip_address", "certificate", "service" |
| `description` | String | No | Asset description |
| `owner_id` | String | Yes | User ID |
| `created_at` | DateTime | Yes | Creation timestamp |
| `updated_at` | DateTime | Yes | Last update timestamp |

**Indexes:**
- `owner_id`: non-unique
- `asset_type`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0e7"),
  "name": "127.0.0.1",
  "asset_type": "ip_address",
  "description": "Resolved IP for 127.0.0.1",
  "owner_id": "64a1b2c3d4e5f6a7b8c9d0e1",
  "created_at": "2026-01-15T10:40:00Z",
  "updated_at": "2026-01-15T10:40:00Z"
}
```

### 8. asset_relationships

Stores relationships between assets.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `source_asset_id` | String | Yes | Source asset ID |
| `target_asset_id` | String | Yes | Target asset ID |
| `relationship_type` | String | Yes | "resolves_to", "has_certificate", "runs_service", "subdomain_of" |
| `description` | String | No | Relationship description |
| `created_at` | DateTime | Yes | Creation timestamp |

**Indexes:**
- `source_asset_id`: non-unique
- `target_asset_id`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0e8"),
  "source_asset_id": "64a1b2c3d4e5f6a7b8c9d0e7",
  "target_asset_id": "64a1b2c3d4e5f6a7b8c9d0e9",
  "relationship_type": "resolves_to",
  "description": "127.0.0.1 resolves to 127.0.0.1",
  "created_at": "2026-01-15T10:40:00Z"
}
```

### 9. dns_records

Stores DNS record information.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `asset_id` | String | Yes | Reference to asset |
| `record_type` | String | Yes | "A", "AAAA", "MX", "TXT", "NS", "CNAME" |
| `name` | String | Yes | DNS name |
| `value` | String | Yes | DNS value |
| `ttl` | Integer | No | TTL value |
| `discovered_at` | DateTime | Yes | Discovery timestamp |

**Indexes:**
- `asset_id`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0e9"),
  "asset_id": "64a1b2c3d4e5f6a7b8c9d0e7",
  "record_type": "A",
  "name": "127.0.0.1",
  "value": "127.0.0.1",
  "ttl": null,
  "discovered_at": "2026-01-15T10:40:00Z"
}
```

### 10. ssl_certificates

Stores SSL/TLS certificate information.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `asset_id` | String | Yes | Reference to asset |
| `domain` | String | Yes | Certificate domain |
| `issuer` | String | No | Certificate issuer |
| `subject` | String | No | Certificate subject |
| `expiration_date` | DateTime | No | Certificate expiration |
| `is_valid` | Boolean | No | Certificate validity |
| `days_until_expiry` | Integer | No | Days until expiry |
| `discovered_at` | DateTime | Yes | Discovery timestamp |

**Indexes:**
- `asset_id`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0ea"),
  "asset_id": "64a1b2c3d4e5f6a7b8c9d0e7",
  "domain": "127.0.0.1",
  "issuer": "localhost",
  "subject": "localhost",
  "expiration_date": "2027-01-01T00:00:00Z",
  "is_valid": true,
  "days_until_expiry": 365,
  "discovered_at": "2026-01-15T10:40:00Z"
}
```

### 11. web_technologies

Stores detected web technologies.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `asset_id` | String | Yes | Reference to asset |
| `name` | String | Yes | Technology name |
| `version` | String | No | Technology version |
| `confidence` | Float | No | Detection confidence (0.0-1.0) |
| `evidence` | String | No | Detection evidence |
| `discovered_at` | DateTime | Yes | Discovery timestamp |

**Indexes:**
- `asset_id`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0eb"),
  "asset_id": "64a1b2c3d4e5f6a7b8c9d0e7",
  "name": "Nginx",
  "version": "1.24.0",
  "confidence": 1.0,
  "evidence": "Matched 'nginx' in response metadata",
  "discovered_at": "2026-01-15T10:40:00Z"
}
```

### 12. zap_scans

Stores ZAP scan records.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `target` | String | Yes | Target host |
| `scan_type` | String | Yes | "passive", "active", "spider" |
| `zap_scan_id` | Integer | No | ZAP scan ID |
| `description` | String | No | Scan description |
| `owner_id` | String | Yes | User ID |
| `status` | String | Yes | "pending", "running", "completed", "failed", "cancelled" |
| `progress` | Integer | No | Scan progress (0-100) |
| `alerts_found` | Integer | No | Number of alerts found |
| `created_at` | DateTime | Yes | Creation timestamp |
| `started_at` | DateTime | No | Scan start timestamp |
| `completed_at` | DateTime | No | Scan completion timestamp |
| `error_message` | String | No | Error message if failed |

**Indexes:**
- `owner_id`: non-unique
- `status`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0ec"),
  "target": "127.0.0.1",
  "scan_type": "passive",
  "zap_scan_id": 1,
  "description": "Passive scan of 127.0.0.1",
  "owner_id": "64a1b2c3d4e5f6a7b8c9d0e1",
  "status": "completed",
  "progress": 100,
  "alerts_found": 5,
  "created_at": "2026-01-15T10:45:00Z",
  "started_at": "2026-01-15T10:45:00Z",
  "completed_at": "2026-01-15T10:47:30Z",
  "error_message": null
}
```

### 13. zap_alerts

Stores ZAP alert records.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `zap_alert_id` | Integer | Yes | ZAP alert ID |
| `name` | String | Yes | Alert name |
| `description` | String | Yes | Alert description |
| `risk` | String | Yes | "informational", "low", "medium", "high", "critical" |
| `confidence` | String | Yes | "low", "medium", "high" |
| `cwe_id` | String | No | CWE identifier |
| `evidence` | String | No | Alert evidence |
| `remediation` | String | No | Remediation recommendation |
| `url` | String | No | Alert URL |
| `param` | String | No | Alert parameter |
| `attack` | String | No | Attack string |
| `other_info` | String | No | Additional info |
| `reference` | String | No | Reference link |
| `scan_id` | String | Yes | Reference to scan |
| `owner_id` | String | Yes | User ID |
| `severity` | String | Yes | Mapped severity |
| `created_at` | DateTime | Yes | Creation timestamp |

**Indexes:**
- `scan_id`: non-unique
- `owner_id`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0ed"),
  "zap_alert_id": 1,
  "name": "Missing Content-Security-Policy Header",
  "description": "No Content-Security-Policy header is present...",
  "risk": "medium",
  "confidence": "high",
  "cwe_id": "CWE-79",
  "evidence": "Header 'Content-Security-Policy' is absent.",
  "remediation": "Add a Content-Security-Policy header...",
  "url": "http://127.0.0.1:8000/",
  "param": "",
  "attack": "",
  "other_info": "",
  "reference": "",
  "scan_id": "64a1b2c3d4e5f6a7b8c9d0ec",
  "owner_id": "64a1b2c3d4e5f6a7b8c9d0e1",
  "severity": "medium",
  "created_at": "2026-01-15T10:47:00Z"
}
```

### 14. ai_conversations

Stores AI assistant conversations.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `title` | String | Yes | Conversation title |
| `target` | String | No | Target host for context |
| `status` | String | Yes | "active", "archived" |
| `owner_id` | String | Yes | User ID |
| `created_at` | DateTime | Yes | Creation timestamp |
| `updated_at` | DateTime | Yes | Last update timestamp |

**Indexes:**
- `owner_id`: non-unique
- `status`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0ee"),
  "title": "XSS Remediation Discussion",
  "target": "127.0.0.1",
  "status": "active",
  "owner_id": "64a1b2c3d4e5f6a7b8c9d0e1",
  "created_at": "2026-01-15T11:00:00Z",
  "updated_at": "2026-01-15T10:45:00Z"
}
```

### 15. ai_messages

Stores AI conversation messages.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `conversation_id` | String | Yes | Reference to conversation |
| `role` | String | Yes | "user", "assistant" |
| `content` | String | Yes | Message content |
| `token_count` | Integer | No | Token count |
| `created_at` | DateTime | Yes | Message timestamp |

**Indexes:**
- `conversation_id`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0ef"),
  "conversation_id": "64a1b2c3d4e5f6a7b8c9d0ee",
  "role": "user",
  "content": "How do I fix XSS?",
  "token_count": 10,
  "created_at": "2026-01-15T11:00:30Z"
}
```

### 16. reports

Stores report generation records.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `_id` | ObjectId | Yes | Auto-generated MongoDB ID |
| `title` | String | Yes | Report title |
| `report_type` | String | Yes | "vulnerability", "assessment", "comprehensive", "executive" |
| `report_format` | String | Yes | "pdf", "html", "csv", "json" |
| `target` | String | No | Target host |
| `owner_id` | String | Yes | User ID |
| `status` | String | Yes | "pending", "generating", "completed", "failed" |
| `file_path` | String | No | Generated file path |
| `file_size` | Integer | No | File size in bytes |
| `created_at` | DateTime | Yes | Creation timestamp |
| `updated_at` | DateTime | Yes | Last update timestamp |
| `completed_at` | DateTime | No | Completion timestamp |
| `error_message` | String | No | Error message if failed |
| `vulnerability_count` | Integer | No | Number of findings |
| `findings_by_severity` | Object | No | Counts by severity level |

**Indexes:**
- `owner_id`: non-unique
- `status`: non-unique
- `created_at`: non-unique

**Example Document:**
```json
{
  "_id": ObjectId("64a1b2c3d4e5f6a7b8c9d0f0"),
  "title": "Q3 2026 Security Assessment",
  "report_type": "comprehensive",
  "report_format": "pdf",
  "target": "127.0.0.1",
  "owner_id": "64a1b2c3d4e5f6a7b8c9d0e1",
  "status": "completed",
  "file_path": "./reports/shadow_report_64a1b2c3d4e5f6a7b8c9d0f0.pdf",
  "file_size": 102456,
  "created_at": "2026-01-15T11:00:00Z",
  "updated_at": "2026-01-15T11:05:00Z",
  "completed_at": "2026-01-15T11:05:00Z",
  "error_message": null,
  "vulnerability_count": 15,
  "findings_by_severity": {
    "critical": 0,
    "high": 2,
    "medium": 5,
    "low": 4,
    "info": 4
  }
}
```

## Data Relationships

```
users (1) ----< targets (many)
users (1) ----< assessments (many)
users (1) ----< recon_results (many)
users (1) ----< zap_scans (many)
users (1) ----< zap_alerts (many)
users (1) ----< ai_conversations (many)
users (1) ----< reports (many)

targets (1) ----< assessments (many)
targets (1) ----< assets (many)

assessments (1) ----< findings (many)

recon_results (1) ----< dns_records (many)
recon_results (1) ----< ssl_certificates (1)
recon_results (1) ----< web_technologies (many)

assets (1) ----< dns_records (many)
assets (1) ----< ssl_certificates (1)
assets (1) ----< web_technologies (many)
assets (1) ----< asset_relationships (many as source)
assets (1) ----< asset_relationships (many as target)

zap_scans (1) ----< zap_alerts (many)

ai_conversations (1) ----< ai_messages (many)

reports (1) ----< report_files (1)
```

## Data Retention

| Collection | Retention Policy |
|------------|-----------------|
| users | Indefinite (until account deletion) |
| targets | Indefinite (until deletion) |
| assessments | Indefinite (until deletion) |
| findings | Indefinite (until deletion) |
| recon_results | Indefinite (until deletion) |
| assets | Indefinite (until deletion) |
| zap_scans | Indefinite (until deletion) |
| zap_alerts | Indefinite (until deletion) |
| ai_conversations | Indefinite (until deletion) |
| ai_messages | Indefinite (until deletion) |
| reports | Configurable via `REPORT_RETENTION_DAYS` (default: 30 days) |

## Backup and Recovery

MongoDB Atlas provides:
- Automated daily backups
- Point-in-time recovery (up to 7 days for free tier)
- Cross-region replication (for paid tiers)

Manual backup can be performed using `mongodump`:

```bash
mongodump --uri="MONGODB_URI" --out=./backup
```

Restore using `mongorestore`:

```bash
mongorestore --uri="MONGODB_URI" ./backup
```

## Security Considerations

1. **Connection Encryption**: All connections to MongoDB Atlas use TLS/SSL encryption
2. **Authentication**: MongoDB Atlas uses username/password authentication
3. **Network Access**: Atlas IP whitelist restricts access to authorized IP addresses
4. **Data at Rest**: MongoDB Atlas encrypts data at rest
5. **No Credentials in Code**: All database credentials are stored in environment variables (`MONGODB_URI`)
