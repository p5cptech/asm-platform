"""Outbound notifications for high-signal attack-surface events.

The admin configures channels (generic webhook, Slack-style webhook, or SMTP
email); this module dispatches an event to every enabled channel subscribed to
it and records each attempt in ``NotificationLog``. Only destinations the admin
has configured are ever contacted, and all sending is best-effort: a failing
channel is logged, never raised, so it cannot break a scan or a replay.
"""
from __future__ import annotations

import json
import smtplib
import urllib.request
from datetime import datetime, timezone
from email.mime.text import MIMEText

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import NotificationChannel, NotificationLog

# Event keys and human labels. Empty channel.events == subscribe to all.
EVENT_LABELS = {
    "new_kev": "New CISA KEV on inventory",
    "new_critical_cve": "New critical CVE on inventory",
    "new_exposure": "New network exposure (open service)",
    "test": "Test notification",
}
_TIMEOUT = 6


def _subscribed(channel: NotificationChannel, event_type: str) -> bool:
    evs = channel.events or []
    return not evs or event_type in evs


def _send_webhook(url: str, payload: dict, slack: bool, headers: dict | None) -> tuple[bool, str]:
    if not url:
        return False, "no target URL configured"
    body = (
        {"text": payload["text"]} if slack else payload
    )
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(str(k), str(v))
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:  # noqa: S310 (admin-configured URL)
            code = resp.getcode()
        if 200 <= code < 300:
            return True, f"HTTP {code}"
        return False, f"HTTP {code}"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)[:300]


def _send_email(channel: NotificationChannel, subject: str, text: str) -> tuple[bool, str]:
    cfg = channel.config or {}
    host = cfg.get("smtp_host")
    recipients = [x.strip() for x in (channel.target or "").split(",") if x.strip()]
    if not host:
        return False, "no SMTP host configured"
    if not recipients:
        return False, "no recipients configured"
    port = int(cfg.get("smtp_port") or 587)
    sender = cfg.get("from") or cfg.get("smtp_user") or "asm@localhost"
    msg = MIMEText(text, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    try:
        use_ssl = bool(cfg.get("smtp_ssl"))
        server = (
            smtplib.SMTP_SSL(host, port, timeout=_TIMEOUT)
            if use_ssl
            else smtplib.SMTP(host, port, timeout=_TIMEOUT)
        )
        with server:
            if not use_ssl and cfg.get("smtp_starttls", True):
                try:
                    server.starttls()
                except smtplib.SMTPException:
                    pass
            if cfg.get("smtp_user"):
                server.login(cfg.get("smtp_user"), cfg.get("smtp_password") or "")
            server.sendmail(sender, recipients, msg.as_string())
        return True, f"sent to {len(recipients)} recipient(s)"
    except Exception as exc:  # noqa: BLE001
        return False, str(exc)[:300]


def _render_text(title: str, summary: str, items: list[dict] | None) -> str:
    lines = [f"[ADR ASM] {title}", "", summary]
    for it in (items or [])[:15]:
        sig = []
        if it.get("is_kev"):
            sig.append("KEV")
        if it.get("exploit_available"):
            sig.append("exploit")
        tag = f" ({', '.join(sig)})" if sig else ""
        lines.append(
            f"  • {it.get('cve_id', '')} {it.get('severity', '')} CVSS "
            f"{it.get('cvss_score', '-')} — {it.get('asset', '')}{tag}"
        )
    extra = len(items or []) - 15
    if extra > 0:
        lines.append(f"  … and {extra} more")
    return "\n".join(lines)


def dispatch_event(
    db: Session,
    event_type: str,
    title: str,
    summary: str,
    items: list[dict] | None = None,
) -> dict:
    channels = db.scalars(
        select(NotificationChannel).where(NotificationChannel.enabled.is_(True))
    ).all()
    text = _render_text(title, summary, items)
    payload = {
        "source": "adr-asm",
        "event": event_type,
        "title": title,
        "summary": summary,
        "text": text,
        "items": (items or [])[:50],
        "ts": datetime.now(timezone.utc).isoformat(),
    }
    sent = failed = 0
    for ch in channels:
        if not _subscribed(ch, event_type):
            continue
        if ch.channel_type == "email":
            ok, detail = _send_email(ch, f"[ADR ASM] {title}", text)
        else:
            ok, detail = _send_webhook(
                ch.target, payload, ch.channel_type == "slack", (ch.config or {}).get("headers")
            )
        ch.last_used_at = datetime.now(timezone.utc)
        ch.last_status = ("ok: " if ok else "error: ") + detail
        db.add(NotificationLog(
            channel_id=ch.id, channel_name=ch.name, event_type=event_type,
            title=title, status="sent" if ok else "failed", detail=detail,
        ))
        sent += 1 if ok else 0
        failed += 0 if ok else 1
    db.commit()
    return {"channels": len(channels), "sent": sent, "failed": failed}


def send_test(db: Session, channel: NotificationChannel) -> tuple[bool, str]:
    title = "Test notification"
    text = _render_text(title, "This is a test alert from ADR ASM notifications.", None)
    if channel.channel_type == "email":
        ok, detail = _send_email(channel, f"[ADR ASM] {title}", text)
    else:
        payload = {
            "source": "adr-asm", "event": "test", "title": title,
            "summary": "Test alert", "text": text, "items": [],
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        ok, detail = _send_webhook(
            channel.target, payload, channel.channel_type == "slack",
            (channel.config or {}).get("headers"),
        )
    channel.last_used_at = datetime.now(timezone.utc)
    channel.last_status = ("ok: " if ok else "error: ") + detail
    db.add(NotificationLog(
        channel_id=channel.id, channel_name=channel.name, event_type="test",
        title=title, status="sent" if ok else "failed", detail=detail,
    ))
    db.commit()
    return ok, detail
