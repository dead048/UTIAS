"""Forward new complete NDJSON lines from one operator-selected file. No network capture."""

import argparse, hashlib, json, os, time
from pathlib import Path
from urllib.parse import urlsplit
import httpx

FIELDS = {
    "value",
    "indicator",
    "url",
    "domain",
    "destination_ip",
    "dst_ip",
    "dns_query",
    "sha256",
    "hash",
    "sender",
    "ip",
    "asset",
    "hostname",
    "device",
    "event",
    "timestamp",
    "time",
    "type",
}


def digest(x):
    return hashlib.sha256(x).hexdigest()


def forward(path, checkpoint, source, url, token):
    stat = path.stat()
    identity = f"{stat.st_dev}-{stat.st_ino}"
    state = json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
    offset = state.get("offset", 0) if state.get("file") == identity else 0
    if offset > stat.st_size:
        offset = 0
    events = []
    with path.open("rb") as file:
        file.seek(offset)
        end = offset
        for _ in range(100):
            line = file.readline(65537)
            if len(line) > 65536:
                raise ValueError("Line exceeds 64 KB")
            if not line.endswith(b"\n"):
                break
            end = file.tell()
            if line.strip():
                event = json.loads(line)
                events.append({k: v for k, v in event.items() if k in FIELDS})
    if not events:
        return False
    signature = digest(json.dumps([identity, offset, events], sort_keys=True).encode())
    res = httpx.post(
        url + "/api/telemetry/batches",
        json={"source": source, "events": events, "batch_id": signature},
        headers={"Authorization": "Bearer " + token},
        timeout=30,
        follow_redirects=False,
    )
    res.raise_for_status()
    job = res.json()["id"]
    if not job:
        raise ValueError("Missing job ID")
    tmp = checkpoint.with_suffix(".pending")
    tmp.write_text(json.dumps(dict(file=identity, offset=end, job=job)))
    tmp.replace(checkpoint)
    print("Accepted", len(events), "events, job", job, flush=True)
    return True


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("path", type=Path)
    p.add_argument("--source", required=True)
    p.add_argument("--checkpoint", type=Path, required=True)
    p.add_argument("--once", action="store_true")
    args = p.parse_args()
    base = os.environ["UTIAS_URL"].rstrip("/")
    u = urlsplit(base)
    if u.scheme != "https" and not (
        u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1")
    ):
        p.error("Use HTTPS or loopback")
    if u.username or u.query or u.fragment:
        p.error("Use a plain service URL")
    if args.path.resolve() in (
        args.checkpoint.resolve(),
        args.checkpoint.with_suffix(".pending").resolve(),
    ):
        p.error("Choose a separate checkpoint")
    key = os.environ["UTIAS_COLLECTOR_TOKEN"]
    while True:
        try:
            if forward(args.path, args.checkpoint, args.source, base, key):
                continue
            if args.once:
                break
            time.sleep(2)
        except (OSError, ValueError, httpx.HTTPError) as exc:
            print(
                "No checkpoint advance.",
                type(exc).__name__,
                getattr(getattr(exc, "response", None), "status_code", ""),
                flush=True,
            )
            if args.once:
                raise SystemExit(1)
            time.sleep(15)
