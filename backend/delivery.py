"""Transactional notification outbox, delivering strictly limited metadata."""

import os
from urllib.parse import urlsplit
import httpx
from .db import Session, Delivery, Record, Org, now, log, demo
from .auth import mail

CHANNELS = {
    "Slack": "SLACK_WEBHOOK_URL",
    "Teams": "TEAMS_WEBHOOK_URL",
    "Webhook": "UTIAS_WEBHOOK_URL",
    "Email": "ALERT_EMAIL",
}


def configured(channel):
    value = os.getenv(CHANNELS[channel], "")
    if channel == "Email":
        return bool(value and os.getenv("MAIL_FROM") and os.getenv("SMTP_HOST"))
    if not value:
        return False
    u = urlsplit(value)
    return u.scheme == "https" and bool(u.hostname) and not u.username


def send(channel, event):
    if demo or not configured(channel):
        raise ValueError("Delivery disabled")
    destination = os.environ[CHANNELS[channel]]
    message = f"UTIAS · {event['resource']} · {event['severity']} · {event['record']}"
    if channel == "Email":
        if not mail(destination, "UTIAS notification", message):
            raise ValueError("Mail offline")
        return
    payload = event
    if channel == "Slack":
        payload = {"text": message, "unfurl_links": False, "unfurl_media": False}
    if channel == "Teams":
        payload = {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "type": "AdaptiveCard",
                        "version": "1.2",
                        "body": [{"type": "TextBlock", "text": message, "wrap": True}],
                    },
                }
            ],
        }
    response = httpx.post(
        destination,
        json=payload,
        headers={"Idempotency-Key": event["id"]},
        timeout=8,
        follow_redirects=False,
    )
    response.raise_for_status()


def deliver():
    if demo:
        return
    with Session.begin() as s:
        d = (
            s.query(Delivery)
            .filter(Delivery.status.in_(["Queued", "Sending"]), Delivery.due <= now())
            .order_by(Delivery.due)
            .with_for_update(skip_locked=True)
            .first()
        )
        if not d:
            return
        d.status = "Sending"
        d.due = now() + 180
        d.attempts += 1
        org = s.get(Org, d.org)
        n = s.get(Record, d.event_id)
        if (
            not org.config.get("notifications")
            or d.channel not in org.config.get("channels", [])
            or not n
            or n.deleted
        ):
            d.status = "Cancelled"
            return
        r = s.get(Record, n.data.get("target"))
        if not r or r.deleted or r.org != d.org:
            d.status = "Cancelled"
            return
        event = dict(
            id=d.id,
            record=r.id,
            resource=r.kind,
            severity=r.severity or "Info",
            timestamp=n.created,
        )
    error = ""
    try:
        send(d.channel, event)
    except Exception as exc:
        error = type(exc).__name__
    with Session.begin() as s:
        row = s.get(Delivery, d.id)
        row.error = error
        row.status = ("Failed" if row.attempts >= 5 else "Queued") if error else "Sent"
        row.due = now() + min(3600, 15 * 2**row.attempts)
        log(s, d.org, "Worker", "Delivery " + d.channel, "notifications", d.id, result=row.status)
