"""Offline deployment settings check. Never prints values or contacts external services."""

import os
import sys
from urllib.parse import urlsplit
from dotenv import load_dotenv
from cryptography.fernet import Fernet


def validate(env):
    failures = []
    for flag, expected in {
        "DEMO": "0",
        "PREVIEW": "0",
        "DEBUG": "0",
        "SECURE_COOKIES": "1",
    }.items():
        if env.get(flag) != expected:
            failures.append(flag + " must be " + expected)
    if not env.get("ADMIN_EMAIL") or len(env.get("ADMIN_PASSWORD", "")) < 12:
        failures.append("Check bootstrap admin settings before first use")
    for k in ["APP_SECRET", "DB_PASSWORD"]:
        if len(env.get(k, "")) < 32:
            failures.append("Configure " + k)
    if len({env.get(k) for k in ["APP_SECRET", "DB_PASSWORD", "BACKUP_KEY"]}) != 3:
        failures.append("Use independent secrets")
    try:
        Fernet(env.get("BACKUP_KEY", "").encode())
    except ValueError:
        failures.append("Set a valid BACKUP_KEY")
    for k in ("BACKUP_KEEP", "BACKUP_HOURS"):
        if not env.get(k, "").isdigit() or int(env[k]) < 1:
            failures.append("Check " + k)
    for k in {
        "PUBLIC_ORIGIN",
        *[n for n in env if n.startswith("FEED_") or n.endswith("_WEBHOOK_URL")],
    }:
        u = urlsplit(env.get(k, ""))
        if u.scheme != "https" or not u.hostname or u.username is not None or u.fragment:
            failures.append("Check HTTPS destination for " + k)
    if env.get("ALLOW_URL_LOOKUPS") == "1" and env.get("ALLOW_VENDOR_LOOKUPS") != "1":
        failures.append("URL lookups require vendor opt-in")
    if env.get("ALERT_EMAIL") and not all(env.get(k) for k in ("MAIL_FROM", "SMTP_HOST")):
        failures.append("Email delivery requires SMTP_HOST and MAIL_FROM")
    return failures


if __name__ == "__main__":
    load_dotenv(".env")
    problems = validate(os.environ)
    if problems:
        print("\n".join(problems))
        sys.exit(1)
    print(
        "Live configuration passed offline checks. Verify TLS, permissions, destinations and recovery in staging."
    )
