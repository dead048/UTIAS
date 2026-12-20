import os
from fastapi import APIRouter, Request
from .auth import DB, ME, allow, issue
from .db import Delivery, Org, Record, Pulse, Token, log, fail, demo, now, rows
from .delivery import CHANNELS, configured
from .providers import VENDORS, PUBLIC, public_status

router = APIRouter(prefix="/api/operations", tags=["Operations"])


@router.get("/connections")
def connections(s=DB, u=ME):
    allow(s, u, "admin")
    config = s.get(Org, u.org).config
    last = s.get(Pulse, "backup")
    deliveries = [
        dict(
            id=d.id,
            channel=d.channel,
            status=d.status,
            attempts=d.attempts,
            created=d.created,
            error=d.error,
        )
        for d in s.query(Delivery).filter_by(org=u.org).order_by(Delivery.created.desc()).limit(25)
    ]
    keys = [
        dict(id=t.id, name=t.name, expires=t.expires)
        for t in s.query(Token).filter_by(org=u.org, user=u.id, kind="collector")
    ]
    return dict(
        collectors=keys,
        delivery=deliveries,
        backup=bool(os.getenv("BACKUP_KEY")),
        lastBackup=last.stamp if last else None,
        channels=[
            dict(
                name=k,
                variable=v,
                configured=configured(k),
                enabled=k in config.get("channels", []),
            )
            for k, v in CHANNELS.items()
        ],
        public=[
            dict(
                name=v[0], alias=k, enabled=not demo and os.getenv("PUBLIC_REPUTATION", "1") == "1"
            )
            for k, v in PUBLIC.items()
        ],
        vendors=[
            dict(
                name=k,
                variable=v,
                configured=bool(os.getenv(v)),
                enabled=not demo
                and bool(os.getenv(v))
                and os.getenv("ALLOW_VENDOR_LOOKUPS") == "1"
                and (k != "URLhaus" or os.getenv("ALLOW_URL_LOOKUPS") == "1"),
            )
            for k, v in VENDORS.items()
        ],
        batches=[
            dict(
                id=r.id,
                name=r.name,
                created=r.created,
                status=r.status,
                matches=r.data.get("matches", 0),
                fetched=r.data.get("fetched", 0),
            )
            for r in rows(s, u.org, "jobs")
            .filter(Record.data["task"].as_string() == "Telemetry")
            .order_by(Record.created.desc())
            .limit(10)
        ],
    )


@router.post("/check")
def check(req: Request, s=DB, u=ME):
    allow(s, u, "admin")
    data = public_status()
    log(s, u.org, u.email, "Check public feeds", "providers", req=req)
    s.commit()
    return data


@router.post("/channels")
def channel(p: dict, req: Request, s=DB, u=ME):
    allow(s, u, "admin")
    if demo:
        fail("Outbound delivery is disabled in demo mode")
    org = s.get(Org, u.org)
    old = set(org.config.get("channels", []))
    key = p.get("name")
    if key not in CHANNELS:
        fail("Select a channel")
    if p.get("enabled") is True:
        if not configured(key):
            fail("Configure the server-side destination first")
        old.add(key)
    else:
        old.discard(key)
    org.config["channels"] = sorted(old)
    log(s, u.org, u.email, "Delivery configuration", "channels", key, req)
    s.commit()
    return {"ok": True}


@router.post("/retry")
def retry(p: dict, req: Request, s=DB, u=ME):
    allow(s, u, "admin")
    row = s.query(Delivery).filter_by(org=u.org, id=p.get("id"), status="Failed").first() or fail(
        "Choose a failed delivery"
    )
    row.attempts = 0
    row.status = "Queued"
    row.due = now()
    log(s, u.org, u.email, "Retry delivery", "channels", row.id, req)
    s.commit()
    return {"ok": True}


@router.post("/collector")
def collector(p: dict, req: Request, s=DB, u=ME):
    allow(s, u, "admin")
    allow(s, u, "detect")
    if p.get("revoke"):
        key = s.query(Token).filter_by(
            org=u.org, user=u.id, kind="collector", id=p["revoke"]
        ).first() or fail("Unknown collector")
        log(s, u.org, u.email, "Revoke collector", "tokens", key.id, req)
        s.delete(key)
        s.commit()
        return {"ok": True}
    name = str(p.get("name", "")).strip()
    if not name or len(name) > 80:
        fail("Use a collector name up to 80 characters")
    value = issue(s, u, "collector", 90 * 86400, name)
    log(s, u.org, u.email, "Create collector", "tokens", name, req)
    s.commit()
    return {"token": value}
