"""Receive authorized event exports and enqueue exactly one job per client batch."""

import json
from fastapi import APIRouter, Request
from sqlalchemy.exc import IntegrityError
from .db import now, add, cipher, fail, log, public, rows, Record, Batch, digest
from .auth import DB, ME, allow
from .intel import normalize, detect
from fastapi import HTTPException

router = APIRouter(prefix="/api/telemetry", tags=["Continuous telemetry"])


def project(events):
    if not isinstance(events, list) or not 1 <= len(events) <= 1000:
        fail("Send 1–1000 structured events")
    out = []
    for ix, e in enumerate(events):
        if not isinstance(e, dict):
            fail("Each event must be an object")
        fields = e.get("fields", e)
        if not isinstance(fields, dict):
            fail("Expected structured fields")
        asset = str(
            fields.get("asset") or fields.get("hostname") or fields.get("device") or "Unknown"
        )[:150]
        values = []
        for field in (
            "value",
            "indicator",
            "domain",
            "destination_ip",
            "dst_ip",
            "dns_query",
            "url",
            "sha256",
            "hash",
            "sender",
            "ip",
        ):
            value = fields.get(field)
            if not isinstance(value, str):
                continue
            try:
                v, t = normalize(value, fields.get("type"))
            except HTTPException:
                continue
            if (v, t) in values:
                continue
            values.append((v, t))
            out.append(
                dict(
                    value=v,
                    type=t,
                    asset=asset,
                    timestamp=str(fields.get("timestamp") or fields.get("time") or now())[:60],
                    event=str(fields.get("event") or field)[:100],
                )
            )
        if not values:
            fail(f"Event {ix + 1} needs at least one valid indicator")
    if len(out) > 5000:
        fail("Maximum 5,000 values per batch")
    return out


@router.post("/batches", status_code=202)
def enqueue(p: dict, req: Request, s=DB, u=ME):
    allow(s, u, "detect")
    source = str(p.get("source") or "Log collector")[:100]
    key = req.headers.get("Idempotency-Key") or p.get("batch_id")
    if not isinstance(key, str) or not (1 <= len(key) <= 200):
        fail("Provide a stable batch_id")
    key = digest(u.id + "|" + source + "|" + key)

    def existing():
        b = s.query(Batch).filter_by(org=u.org, key=key).first()
        if b:
            return public(s.get(Record, b.job))

    prior = existing()
    if prior:
        return prior
    events = project(p.get("events"))
    job = add(
        s,
        u.org,
        "jobs",
        source,
        "Queued",
        task="Telemetry",
        progress=0,
        attempt=0,
        fetched=len(events),
        submittedBy=u.id,
    )
    s.flush()
    payload = json.dumps(dict(events=events, source=source))
    s.add(Batch(org=u.org, key=key, job=job.id, payload=cipher.encrypt(payload.encode()).decode()))
    log(s, u.org, u.email, "Telemetry received", "jobs", job.id, req)
    try:
        s.commit()
    except IntegrityError:
        s.rollback()
        prior = existing()
        if prior:
            return prior
        raise
    return public(job)


@router.get("/batches/{job_id}")
def status(job_id: str, s=DB, u=ME):
    allow(s, u, "detect")
    r = rows(s, u.org, "jobs").filter(Record.id == job_id).first()
    if not r or r.data.get("submittedBy") != u.id:
        fail("No such batch", 404)
    return public(r)


def process(s, job):
    batch = s.query(Batch).filter_by(org=job.org, job=job.id).one()
    data = json.loads(cipher.decrypt(batch.payload.encode()))
    result = detect(s, job.org, data, "Collector")
    job.data.update(
        matches=result["matches"],
        added=result["matches"],
        skipped=result["fetched"] - result["matches"],
        failed=0,
    )
    batch.payload = None
