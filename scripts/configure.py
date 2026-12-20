"""Bootstrap one installation without overwriting existing credentials."""

import argparse
import base64
import getpass
import os
import re
import secrets
from pathlib import Path
from urllib.parse import urlsplit


def setup(live):
    if Path(".env").exists():
        if live:
            raise SystemExit(
                "An .env already exists. Use a separate fresh installation for live data."
            )
        return
    example = Path(".env.example").read_text()
    for key in ["APP_SECRET", "DB_PASSWORD"]:
        example = example.replace(key + "=\n", key + "=" + secrets.token_hex(32) + "\n")
    if live:
        url = input("Public HTTPS origin (no trailing path) > ").strip().rstrip("/")
        u = urlsplit(url)
        if (
            u.scheme != "https"
            or not u.hostname
            or u.username
            or u.query
            or u.fragment
            or u.path
            or not re.fullmatch(r"https://[a-zA-Z0-9.-]+(:[0-9]+)?", url)
        ):
            raise SystemExit("Enter the HTTPS origin of your private deployment")
        email = input("Administrator email > ").strip().lower()
        if not re.fullmatch(r"[a-z0-9._+-]+@[a-z0-9.-]+[.][a-z]+", email):
            raise SystemExit("Enter a valid email address")
        password = getpass.getpass("Temporary admin password (16–128 characters) > ")
        if not re.fullmatch(r"[A-Za-z0-9_+=.!@%-]{16,128}", password):
            raise SystemExit("Use 16–128 letters, digits or _+=.!@%- for the bootstrap password")
        if password != getpass.getpass("Repeat password > "):
            raise SystemExit("Passwords do not match")
        example = example.replace("DEMO=1", "DEMO=0").replace(
            "SECURE_COOKIES=0", "SECURE_COOKIES=1"
        )
        example = example.replace("# ADMIN_EMAIL=", "ADMIN_EMAIL=" + email).replace(
            "# ADMIN_PASSWORD=", "ADMIN_PASSWORD=" + password
        )
        example = example.replace(
            "# PUBLIC_ORIGIN=https://security.example", "PUBLIC_ORIGIN=" + url
        )
        example = example.replace(
            "# BACKUP_KEY=",
            "BACKUP_KEY=" + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
        )
    with os.fdopen(os.open(".env", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as f:
        f.write(example)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live", action="store_true")
    setup(parser.parse_args().live)
