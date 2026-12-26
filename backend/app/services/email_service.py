"""Configurable SMTP email service for SHADOW.

Never logs reset tokens or credentials. Never fabricates delivery success
when SMTP is unconfigured or fails.
"""

from email.message import EmailMessage
import html
import logging
import smtplib
from typing import Tuple

from app.core.config import settings

logger = logging.getLogger(__name__)


def is_smtp_configured() -> bool:
    return bool(settings.smtp_host and settings.smtp_from_email)


def _render_template(title: str, body_html: str) -> str:
    safe_title = html.escape(title)
    return (
        "<!doctype html><html><body style='font-family:Inter,Arial,sans-serif;"
        "background:#080B10;color:#F1F5F9;padding:24px;'>"
        "<div style='max-width:560px;margin:0 auto;background:#121820;"
        "border:1px solid #243041;border-radius:12px;padding:24px;'>"
        "<h2 style='margin:0 0 12px;color:#00E58F;'>SHADOW</h2>"
        f"<h3 style='margin:0 0 12px;'>{safe_title}</h3>"
        f"<div style='color:#CBD5E1;line-height:1.5;'>{body_html}</div>"
        "<hr style='border:0;border-top:1px solid #243041;margin:20px 0;'/>"
        "<p style='font-size:12px;color:#94A3B8;margin:0;'>"
        "Automated security notice from SHADOW. If you did not request this action, "
        "you may safely ignore this email.</p></div></body></html>"
    )


def send_email(to_email: str, subject: str, html_body: str, text_body: str) -> Tuple[bool, str]:
    """Send an email via configured SMTP. Returns (sent, reason)."""
    if not is_smtp_configured():
        logger.info("SMTP not configured; skipping outbound email delivery.")
        return False, "smtp_not_configured"

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"{settings.smtp_from_name} <{settings.smtp_from_email}>"
    msg["To"] = to_email
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as server:
            if settings.smtp_use_tls:
                server.starttls()
            if settings.smtp_username and settings.smtp_password:
                server.login(settings.smtp_username, settings.smtp_password)
            server.send_message(msg)
        return True, "sent"
    except Exception as exc:  # noqa: BLE001
        logger.warning("SMTP delivery failed (%s).", type(exc).__name__)
        return False, "smtp_error"


def send_password_reset_email(to_email: str, reset_url: str, expire_minutes: int) -> Tuple[bool, str]:
    safe_url = html.escape(reset_url, quote=True)
    html_body = _render_template(
        "Password Reset Request",
        f"<p>A password reset was requested for your SHADOW account.</p>"
        f"<p><a href='{safe_url}' style='display:inline-block;padding:10px 16px;"
        f"background:#00E58F;color:#080B10;text-decoration:none;border-radius:8px;"
        f"font-weight:600;'>Reset Password</a></p>"
        f"<p>This link expires in {int(expire_minutes)} minutes and can only be used once.</p>",
    )
    text_body = (
        f"A password reset was requested for your SHADOW account.\n"
        f"Use this link within {int(expire_minutes)} minutes (single use):\n{reset_url}\n"
    )
    return send_email(to_email, "SHADOW — Password Reset Request", html_body, text_body)


def send_password_changed_email(to_email: str) -> Tuple[bool, str]:
    html_body = _render_template(
        "Password Changed",
        "<p>Your SHADOW account password has been successfully updated.</p>"
        "<p>If you did not make this change, contact your administrator immediately.</p>",
    )
    return send_email(
        to_email,
        "SHADOW — Your Password Was Changed",
        html_body,
        "Your SHADOW account password has been successfully updated.",
    )


def send_account_status_email(to_email: str, activated: bool) -> Tuple[bool, str]:
    label = "Activated" if activated else "Deactivated"
    html_body = _render_template(
        f"Account {label}",
        f"<p>Your SHADOW account status has been updated to: <strong>{label}</strong>.</p>",
    )
    return send_email(
        to_email,
        f"SHADOW — Account {label}",
        html_body,
        f"Your SHADOW account has been {label.lower()}.",
    )
