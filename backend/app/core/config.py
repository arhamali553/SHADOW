"""Basic application configuration.

Values come from environment variables with sensible defaults so the
service can be tuned without editing code. No extra dependencies are
required beyond the already-installed pydantic/stdlib.
"""

import os
from dotenv import load_dotenv

load_dotenv(override=True)


class Settings:
    def __init__(self) -> None:
        self.app_name = os.getenv("SHADOW_APP_NAME", "SHADOW - Security Assessment Platform")
        self.version = os.getenv("SHADOW_VERSION", "1.1.0")
        self.host = os.getenv("SHADOW_HOST", "127.0.0.1")
        self.port = int(os.getenv("SHADOW_PORT", "8000"))
        self.debug = os.getenv("SHADOW_DEBUG", "false").lower() == "true"
        # Cloud-only runtime. Ignore legacy local settings without changing .env.
        self.database_mode = "atlas"
        self.mongodb_uri = os.getenv("MONGODB_URI", "")
        self.mongodb_db_name = os.getenv("MONGODB_DB_NAME", "shadow_db")
        self.jwt_secret_key = os.getenv("JWT_SECRET_KEY", "")
        self.jwt_algorithm = os.getenv("JWT_ALGORITHM", "HS256")
        self.jwt_access_token_expire_minutes = int(
            os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "30")
        )
        # Assessment engine configuration
        self.assessment_allowed_hosts = os.getenv(
            "ASSESSMENT_ALLOWED_HOSTS", "127.0.0.1,localhost"
        ).split(",")
        self.assessment_max_concurrent = int(
            os.getenv("ASSESSMENT_MAX_CONCURRENT", "3")
        )
        self.assessment_timeout_seconds = int(
            os.getenv("ASSESSMENT_TIMEOUT_SECONDS", "300")
        )
        # Rate limiting configuration
        self.rate_limit_requests_per_minute = int(
            os.getenv("RATE_LIMIT_REQUESTS_PER_MINUTE", "60")
        )
        # Reconnaissance configuration
        self.recon_dns_timeout_seconds = int(
            os.getenv("RECON_DNS_TIMEOUT_SECONDS", "10")
        )
        self.recon_ssl_timeout_seconds = int(
            os.getenv("RECON_SSL_TIMEOUT_SECONDS", "10")
        )
        self.recon_http_timeout_seconds = int(
            os.getenv("RECON_HTTP_TIMEOUT_SECONDS", "10")
        )
        self.recon_max_subdomains = int(
            os.getenv("RECON_MAX_SUBDOMAINS", "5")
        )
        # Vulnerability assessment configuration
        self.vuln_cvss_enabled = os.getenv("VULN_CVSS_ENABLED", "true").lower() == "true"
        self.vuln_max_findings_per_scan = int(
            os.getenv("VULN_MAX_FINDINGS_PER_SCAN", "100")
        )
        # AI Assistant configuration
        self.gemini_api_key = os.getenv("GEMINI_API_KEY", "")
        self.ai_api_key = os.getenv("AI_API_KEY", "") or self.gemini_api_key
        default_provider = "gemini" if self.gemini_api_key and not os.getenv("AI_PROVIDER") else os.getenv("AI_PROVIDER", "openai")
        self.ai_provider = default_provider
        self.ai_api_url = os.getenv("AI_API_URL", "https://api.openai.com/v1")
        default_model = "gemini-2.5-flash" if self.ai_provider == "gemini" and not os.getenv("AI_MODEL") else os.getenv("AI_MODEL", "gpt-3.5-turbo")
        self.ai_model = default_model
        self.ai_max_tokens = int(os.getenv("AI_MAX_TOKENS", "2000"))
        self.ai_temperature = float(os.getenv("AI_TEMPERATURE", "0.7"))
        self.ai_requests_per_minute = int(os.getenv("AI_REQUESTS_PER_MINUTE", "20"))
        self.ai_streaming_enabled = os.getenv("AI_STREAMING_ENABLED", "false").lower() == "true"
        self.ai_timeout_seconds = int(os.getenv("AI_TIMEOUT_SECONDS", "30"))
        # Reporting configuration
        self.report_storage_path = os.getenv("REPORT_STORAGE_PATH", "./reports")
        self.report_max_file_size = int(os.getenv("REPORT_MAX_FILE_SIZE_MB", "10")) * 1024 * 1024
        self.report_retention_days = int(os.getenv("REPORT_RETENTION_DAYS", "30"))
        # Environment & deployment configuration
        self.app_env = os.getenv("APP_ENV", "development").lower()
        self.frontend_url = os.getenv("FRONTEND_URL", "http://127.0.0.1:5173").rstrip("/")
        self.backend_url = os.getenv("BACKEND_URL", "http://127.0.0.1:8000").rstrip("/")
        self.allowed_origins = [
            o.strip()
            for o in os.getenv(
                "ALLOWED_ORIGINS",
                "http://127.0.0.1:5173,http://localhost:5173,http://127.0.0.1:8000,http://localhost:8000",
            ).split(",")
            if o.strip()
        ]
        self.allowed_hosts = [
            h.strip()
            for h in os.getenv("ALLOWED_HOSTS", "127.0.0.1,localhost,0.0.0.0,testserver").split(",")
            if h.strip()
        ]
        self.log_level = os.getenv("LOG_LEVEL", "INFO").upper()
        # Password reset & SMTP email configuration (optional; never hardcoded)
        self.password_reset_expire_minutes = int(
            os.getenv("PASSWORD_RESET_EXPIRE_MINUTES", "15")
        )
        self.smtp_host = os.getenv("SMTP_HOST", "")
        self.smtp_port = int(os.getenv("SMTP_PORT", "587") or "587")
        self.smtp_username = os.getenv("SMTP_USERNAME", "")
        self.smtp_password = os.getenv("SMTP_PASSWORD", "")
        self.smtp_use_tls = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
        self.smtp_from_email = os.getenv("SMTP_FROM_EMAIL", "")
        self.smtp_from_name = os.getenv("SMTP_FROM_NAME", "SHADOW")


settings = Settings()
