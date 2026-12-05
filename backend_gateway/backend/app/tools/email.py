"""Email execution adapter supporting honest local simulation and optional SMTP."""

from datetime import datetime, timezone
from email.message import EmailMessage
import smtplib
from typing import Any
import uuid

from backend.app.config import get_settings


class EmailTool:
    """Controlled email adapter supporting draft creation, local simulation, and configurable SMTP."""

    def execute(self, operation: str, resource: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if operation not in {"draft", "send"}:
            raise PermissionError(f"Email adapter does not support operation '{operation}'.")

        to_raw = arguments.get("to")
        recipients = [to_raw] if isinstance(to_raw, str) else list(to_raw or [])
        cc_list = list(arguments.get("cc") or [])
        attachments = list(arguments.get("attachments") or [])
        subject = str(arguments.get("subject") or "")
        body = str(arguments.get("body") or "")

        message_id = f"sim_msg_{uuid.uuid4().hex[:12]}"
        if operation == "draft":
            return {
                "simulated": True,
                "delivery_status": "DRAFT_CREATED",
                "message_id": message_id,
                "to": recipients,
                "cc": cc_list,
                "subject": subject,
                "body_preview": body[:160],
                "attachments": attachments,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

        settings = get_settings()
        if settings.email_mode.strip().lower() == "smtp":
            if not settings.smtp_host or not settings.smtp_user or not settings.smtp_password:
                raise ValueError(
                    "EMAIL_MODE='smtp' requires SMTP_HOST, SMTP_USER, and SMTP_PASSWORD to be configured."
                )
            msg = EmailMessage()
            msg["Subject"] = subject
            msg["From"] = settings.smtp_from or settings.smtp_user
            msg["To"] = ", ".join(recipients)
            if cc_list:
                msg["Cc"] = ", ".join(cc_list)
            msg.set_content(body)
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
                server.starttls()
                server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(msg)
            return {
                "simulated": False,
                "delivery_status": "SMTP_SENT",
                "message_id": f"smtp_msg_{uuid.uuid4().hex[:12]}",
                "to": recipients,
                "cc": cc_list,
                "subject": subject,
                "attachments": attachments,
                "note": f"Delivered via configured SMTP host '{settings.smtp_host}'.",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }

        return {
            "simulated": True,
            "delivery_status": "SIMULATED_SENT",
            "message_id": message_id,
            "to": recipients,
            "cc": cc_list,
            "subject": subject,
            "attachments": attachments,
            "note": "Simulated email execution only; no external SMTP server contacted.",
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
