import asyncio
import collections
import json
import os
import statistics
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Query, Request, Response
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from redis import Redis
from sqlalchemy import text, func
from sqlalchemy.exc import IntegrityError

from .auth import DB, ME, allow, api, current, mail, profile, role
from .db import (
    add,
    DEFAULTS,
    Audit,
    Event,
    Org,
    Pulse,
    Record,
    Session,
    Snapshot,
    User,
    demo,
    engine,
    fail,
    log,
    notify,
    now,
    public,
    rows,
    uid,
)
from .intel import detect, import_batch, score
from .reports import download, snapshot, stamp
from .seed import seed
from .service import KINDS, accessible, admin, canread, create, listdata, related, update
from .worker import threads
from .catalog import visible, summary, listing as sql_listing
from .operations import router as operations
from .stream import router as stream
from .db import Observation, Receipt

cache = (
    Redis.from_url(os.environ["REDIS_URL"], socket_timeout=2) if os.getenv("REDIS_URL") else None
)


@asynccontextmanager
async def lifespan(app):
    seed()
    if os.getenv("EMBED_WORKERS", "1") == "1":
        threads()
    yield


app = FastAPI(title="UTIAS", version="1.0.0", lifespan=lifespan)
app.include_router(api)
app.include_router(operations)
app.include_router(stream)
app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=3)
times = collections.deque(maxlen=500)
limits = collections.Counter()


@app.exception_handler(IntegrityError)
def conflict(req, e):
    return JSONResponse({"detail": "Duplicate or invalid reference"}, 409)


@app.middleware("http")
async def secure_request(req: Request, call):
    req.state.rid = uid()
    start = time.monotonic()
    path = req.url.path

    def error(msg, code):
        return JSONResponse({"detail": msg}, code)

    if req.method not in ("GET", "HEAD", "OPTIONS"):
        origin = os.getenv("PUBLIC_ORIGIN", "").rstrip("/")
        if origin and req.headers.get("origin") not in (None, origin):
            return error("Unrecognized origin", 403)
        if req.headers.get("sec-fetch-site") == "cross-site" or (
            req.headers.get("content-type", "").split(";")[0] != "application/json"
            and (
                req.method != "DELETE"
                or not req.headers.get("authorization")
                and req.headers.get("sec-fetch-site") != "same-origin"
            )
        ):
            return error("Same-origin JSON required", 403)
        length = req.headers.get("content-length", "0")
        if not length.isdigit() or len(length) > 12 or int(length) > 8388608:
            return error("Upload too large", 413)
        body = bytearray()
        async for chunk in req.stream():
            if len(body) + len(chunk) > 8388608:
                return error("Upload too large", 413)
            body.extend(chunk)
        req._body = bytes(body)
    if path.startswith("/api/"):
        minute = int(time.time() / 60)
        ip = req.client.host if req.client else "local"
        key = f"{minute}:{ip}:" + (
            "auth"
            if path in ["/api/auth/login", "/api/auth/forgot-password", "/api/auth/verify-2fa"]
            else "api"
        )
        with Session() as s:
            org = s.query(Org).first()
            cfg = org.config if org else DEFAULTS
        if req.method == "POST" and len(await req.body()) > cfg["maxUpload"] * 1048576:
            return error("Upload too large", 413)
        if cache:
            qty = cache.incr(key)
            cache.expire(key, 120)
        else:
            limits[key] += 1
            qty = limits[key]
            if len(limits) > 2000:
                for x in list(limits):
                    if not x.startswith(str(minute)):
                        del limits[x]
        if qty > (35 if key.endswith("auth") else cfg["rate"]):
            return error("Too many requests. Try again in a minute.", 429)
    try:
        res = await call(req)
    except Exception as exc:
        if os.getenv("DEBUG") == "1":
            raise
        print(json.dumps(dict(id=req.state.rid, error=type(exc).__name__)), flush=True)
        res = error("Request failed", 500)
    ms = round((time.monotonic() - start) * 1000, 1)
    times.append((ms, res.status_code >= 500))
    if path.startswith("/api/"):
        print(
            json.dumps(dict(id=req.state.rid, method=req.method, status=res.status_code, ms=ms)),
            flush=True,
        )
    res.headers.update(
        {
            "X-Request-ID": req.state.rid,
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "X-Frame-Options": "DENY",
            "Cache-Control": "no-store",
        }
    )
    if path not in ("/docs", "/redoc"):
        res.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
        )
    return res


@app.get("/health/live")
def live():
    return {"status": "ok"}


@app.get("/health")
@app.get("/health/ready")
def health(s=DB):
    s.execute(text("SELECT 1"))
    if cache:
        cache.ping()
    return live()


@app.get("/api/system/health")
def system(s=DB, u=ME):
    allow(s, u, "health")
    beats = {p.name: "Online" if now() - p.stamp < 100 else "Stale" for p in s.query(Pulse)}
    size = (
        s.scalar(text("SELECT pg_database_size(current_database())"))
        if engine.dialect.name == "postgresql"
        else s.scalar(text("PRAGMA page_count")) * s.scalar(text("PRAGMA page_size"))
    )
    return dict(
        API="Online",
        Database=engine.dialect.name,
        Redis="Online" if cache and cache.ping() else "Local mode",
        Worker=beats.get("worker", "Starting"),
        Scheduler=beats.get("scheduler", "Starting"),
        Queue=rows(s, u.org, "jobs").filter_by(status="Queued").count(),
        Failed=rows(s, u.org, "jobs").filter_by(status="Failed").count(),
        Latency=f"{statistics.mean([v for v, e in times] or [0]):.1f} ms",
        Errors=f"{sum(e for v, e in times) / max(len(times), 1):.2%}",
        Storage=f"{size / 1048576:.1f} MB",
        Backup=stamp(s.get(Pulse, "backup").stamp)
        if s.get(Pulse, "backup")
        else os.getenv("LAST_BACKUP", "Not recorded"),
        Version="1.0.0",
    )


@app.get("/metrics")
def metrics(s=DB, u=ME):
    data = system(s, u)
    return Response(
        f"utias_jobs_queued {data['Queue']}\nutias_jobs_failed {data['Failed']}\nutias_latency_ms {data['Latency'].split()[0]}\nutias_errors {sum(e for _, e in times)}\n",
        media_type="text/plain",
    )


@app.get("/api/events")
async def events(req: Request):
    with Session() as s:
        u = current(req, s)
        o = u.org
        user = u.id
        version = u.version

    async def feed():
        last = None
        for _ in range(28):
            with Session() as s:
                if s.get(User, user).version != version:
                    return
                count = visible(s, s.get(User, user), "notifications").count()
            if last != count:
                yield f"data: {count}\n\n"
                last = count
            else:
                yield ": keepalive\n\n"
            await asyncio.sleep(2)

    return StreamingResponse(
        feed(), media_type="text/event-stream", headers={"X-Accel-Buffering": "no"}
    )


@app.get("/api/workspace")
def workspace(s=DB, u=ME):
    out = {k: [] for k in KINDS}
    seen = {x.notice for x in s.query(Receipt.notice).filter_by(org=u.org, user=u.id)}
    perms = role(s, u).permissions
    for kind in KINDS:
        if kind in ("jobs", "data-sources") and "sources" not in perms:
            continue
        q = visible(s, u, kind).order_by(Record.created.desc(), Record.id)
        if kind in (
            "iocs",
            "alerts",
            "incidents",
            "reports",
            "detections",
            "jobs",
            "notifications",
        ):
            q = q.limit(250)
        for r in q:
            value = public(r)
            if kind == "notifications" and r.id in seen:
                value["status"] = "Read"
            out[kind].append(value)
    out["newAlerts"] = (
        visible(s, u, "alerts")
        .filter(
            Record.status == "New", func.coalesce(Record.data["snooze"].as_integer(), 0) <= now()
        )
        .count()
    )
    out["people"] = [x.name for x in s.query(User).filter_by(org=u.org, active=1)]
    out["me"] = profile(s, u)
    out["recent"] = [
        x.target
        for x in s.query(Audit)
        .filter_by(org=u.org, action="Investigate", actor=u.email)
        .order_by(Audit.created.desc())
        .limit(8)
    ]
    if out["recent"]:
        out["recentRecords"] = [
            public(r) for r in rows(s, u.org, "iocs").filter(Record.id.in_(out["recent"]))
        ]
    return JSONResponse(out)


@app.get("/api/lookups/records")
def lookup_records(q: str = "", root: str = "", scope: str = "graph", s=DB, u=ME):
    kinds = ["iocs", "actors", "campaigns", "malware"]
    if scope != "watchlists":
        kinds.extend(["alerts", "incidents"])
    if scope == "graph":
        kinds.extend(["detections", "watchlists"])
    records = visible(s, u).filter(Record.kind.in_(kinds))
    if root:
        records = records.filter_by(id=root)
    elif q.strip():
        records = records.filter(
            func.lower(Record.name).contains(q.strip().lower()[:2048], autoescape=True)
        )
    return [
        dict(id=i, kind=k, name=n)
        for i, k, n in records.with_entities(Record.id, Record.kind, Record.name)
        .order_by(Record.created.desc())
        .limit(100)
    ]


@app.get("/api/lookups/filters/{kind}")
def facets(kind: str, s=DB, u=ME):
    canread(s, u, kind)
    fields = {
        "iocs": "type severity reputation status sources tags country",
        "alerts": "severity status rule type owner source",
        "incidents": "severity status owner priority team",
        "actors": "region motivation tags",
        "malware": "category platforms",
        "campaigns": "status sectors",
        "watchlists": "status",
        "data-sources": "type status",
        "jobs": "name status task",
        "reports": "type author",
        "detections": "severity source status asset",
        "audit-logs": "actor action resource result",
    }
    audit = kind == "audit-logs"
    q = s.query(Audit).filter_by(org=u.org) if audit else visible(s, u, kind)
    result = {}
    for key in fields.get(kind, "").split():
        col = getattr(Audit, key) if audit else getattr(Record, key, None)
        if col is None:
            col = Record.data[key].as_string()
        if key in ("sources", "tags"):
            if engine.dialect.name == "postgresql":
                col = func.json_array_elements_text(Record.data[key])
                opts = q.with_entities(col).distinct()
            else:
                parts = func.json_each(Record.data[key]).table_valued(
                    "value", joins_implicitly=True
                )
                opts = q.with_entities(parts.c.value)
        else:
            opts = q.with_entities(col)
        result[key] = sorted(x for (x,) in opts.distinct().limit(1000) if x)
    return result


@app.get("/api/overview")
def overview(days: int = 7, s=DB, u=ME):
    if days not in (1, 7, 30):
        fail("Unsupported range")
    return summary(s, u, days)


@app.get("/api/dashboard/{section}")
def dashboard(section: str, s=DB, u=ME):
    if section == "summary":
        d = summary(s, u, 7)
        total, new, critical, opened = [m["total"] for m in d["metrics"]]
        return dict(
            total=total,
            new=new,
            critical=critical,
            open=opened,
            average=d["average"],
            matches=d["detections"],
        )
    d = {
        k: [public(x) for x in visible(s, u, k)]
        for k in ["alerts", "iocs", "data-sources"]
        if k != "data-sources" or "sources" in role(s, u).permissions
    }
    i = d["iocs"]
    if section == "timeseries":
        return {
            k: collections.Counter(stamp(r["created"])[:10] for r in d[k])
            for k in ["iocs", "alerts"]
        }
    if section == "top-threats":
        return {
            k: collections.Counter(r.get(k) for r in i if r.get(k)).most_common(10)
            for k in ["actor", "country", "malware", "campaign"]
        }
    if section == "source-health":
        allow(s, u, "sources")
        return d["data-sources"]
    fail("Unknown dashboard", 404)


@app.get("/api/reports/{id}/download")
@app.get("/api/incidents/{id}/report")
def report(id: str, format: str = "pdf", s=DB, u=ME):
    r = visible(s, u).filter_by(id=id).first() or fail("Report not found", 404)
    if r.kind == "reports":
        data = s.query(Snapshot).filter_by(report=id, org=u.org).one().content
    elif r.kind == "incidents":
        allow(s, u, "reports")
        data = snapshot(s, u.org, dict(type="Incident report", target=id, name=r.name))
    else:
        fail("Report not found", 404)
    log(s, u.org, u.email, "Download", r.kind, id)
    s.commit()
    return download(data, format)


@app.post("/api/iocs/bulk-import")
def importer(p: dict, req: Request, s=DB, u=ME):
    allow(s, u, "intel")
    res = import_batch(s, u.org, p.get("items"), "Upload", u.name)
    log(s, u.org, u.email, "Import", "iocs", str(res["fetched"]), req)
    s.commit()
    return res


@app.post("/api/detections")
def match(p: dict, req: Request, s=DB, u=ME):
    allow(s, u, "detect")
    res = detect(s, u.org, p, u.name)
    log(s, u.org, u.email, "Telemetry", "detections", str(res["matches"]), req)
    s.commit()
    return res


@app.post("/api/{kind}/bulk-update")
def bulk(kind: str, p: dict, req: Request, s=DB, u=ME):
    if kind not in ["alerts", "iocs", "notifications"]:
        fail("Unknown collection")
    ids = p.get("ids")
    if not isinstance(ids, list) or not 1 <= len(ids) <= 5000:
        fail("Select 1–5,000 records")
    if kind == "iocs" and p.get("action") == "queue-enrichment":
        allow(s, u, "intel")
        if len(ids) > 25:
            fail("Enrich up to 25 records per run")
        for i in dict.fromkeys(ids):
            r = accessible(s, u, kind, i)
            add(
                s,
                u.org,
                "jobs",
                "Enrich · " + r.name,
                "Queued",
                task="Enrichment",
                indicator=i,
                progress=0,
                attempt=0,
            )
            log(s, u.org, u.email, "Queue enrichment", kind, i, req)
        s.commit()
        return {"count": len(set(ids)), "test": "Enrichment queued"}
    for i in ids:
        r = accessible(s, u, kind, i)
        update(s, u, r, p, p.get("action", "edit"))
        log(s, u.org, u.email, "Bulk " + p.get("action", "edit"), kind, i, req)
    s.commit()
    return {"count": len(ids)}


@app.get("/api/{kind}")
def listing(
    kind: str,
    req: Request,
    page: int = Query(1, ge=1),
    limit: int = Query(50, ge=1, le=500),
    q: str = "",
    status: str = "",
    severity: str = "",
    type: str = "",
    sort: str = "created",
    order: str = "desc",
    s=DB,
    u=ME,
):
    canread(s, u, kind)
    if kind in KINDS or kind == "audit-logs":
        return sql_listing(s, u, kind, dict(req.query_params), page, limit, sort, order)
    result = [
        r
        for r in listdata(s, u, kind)
        if (not q or q.lower() in str(r).lower())
        and (not status or r.get("status") == status)
        and (not severity or r.get("severity") == severity)
        and (not type or r.get("type") == type)
    ]
    result.sort(
        key=lambda x: (
            x.get(sort) is not None,
            x.get(sort) if isinstance(x.get(sort), (int, float)) else str(x.get(sort)),
        ),
        reverse=order == "desc",
    )
    return dict(total=len(result), items=result[(page - 1) * limit : page * limit])


@app.get("/api/{kind}/{id}/relationships")
@app.get("/api/{kind}/{id}/timeline")
@app.get("/api/{kind}/{id}")
def detail(kind: str, id: str, req: Request, s=DB, u=ME):
    r = accessible(s, u, kind, id)
    d = public(r)
    events = [
        dict(id=e.id, created=e.created, actor=e.actor, title=e.title, body=e.body)
        for e in s.query(Event).filter_by(org=u.org, record=id).order_by(Event.created.desc())
    ]
    events.append(
        dict(id=id, created=r.created, actor="UTIAS", title="Record created", body=r.name)
    )
    rel = related(s, u, r)
    if req.url.path.endswith("/relationships"):
        return rel
    if req.url.path.endswith("/timeline"):
        return events
    if kind == "iocs":
        d["observations"] = [
            dict(source=x.source, created=x.created, **x.details)
            for x in s.query(Observation)
            .filter_by(org=u.org, indicator=id)
            .order_by(Observation.created.desc())
            .limit(30)
        ]
        d["reasons"] = score(r.data, s.get(Org, u.org).config["weights"])[1]
        log(s, u.org, u.email, "Investigate", kind, id, req)
        s.commit()
    if kind == "reports":
        content = s.query(Snapshot).filter_by(org=u.org, report=id).one().content
        d["preview"] = dict(content, rows=content["rows"][:20])
    return dict(d, timeline=events, relationships=rel)


def mutate(req, s, u, k, i, p, action):
    o = u.org
    canread(s, u, k)
    if k in ["users", "roles", "settings", "keys"]:
        out = admin(s, u, k, i, p, action)
    elif k not in KINDS:
        fail("Read only", 403)
    elif action == "email" and k == "reports":
        allow(s, u, "reports")
        r = accessible(s, u, k, i)
        if not demo:
            data = s.query(Snapshot).filter_by(org=o, report=i).one().content
            if not mail(u.email, r.name, "UTIAS report", download(data, "pdf").body):
                fail("Configure SMTP before sending")
        notify(s, o, ("Demo delivery · " if demo else "Sent · ") + r.name, user=u.id)
        out = {"ok": True}
    else:
        record = update(s, u, accessible(s, u, k, i), p, action) if i else create(s, u, k, p)
        out = public(record)
    log(s, o, u.email, action, k, i or out.get("id", ""), req)
    s.commit()
    return out


@app.post("/api/{kind}")
def post(kind: str, p: dict, req: Request, s=DB, u=ME):
    return mutate(req, s, u, kind, None, p, "create")


@app.patch("/api/{kind}/{id}")
def patch(kind: str, id: str, p: dict, req: Request, s=DB, u=ME):
    return mutate(req, s, u, kind, id, p, "edit")


@app.delete("/api/{kind}/{id}")
def delete(kind: str, id: str, req: Request, s=DB, u=ME):
    return mutate(req, s, u, kind, id, {}, "delete")


@app.post("/api/{kind}/{id}/{action}")
def action(kind: str, id: str, action: str, req: Request, p: dict = {}, s=DB, u=ME):
    return mutate(req, s, u, kind, id, p, action)


@app.post("/api/export/{kind}/log/record")
def exported(kind: str, req: Request, s=DB, u=ME):
    canread(s, u, kind)
    log(s, u.org, u.email, "Export", kind, req=req)
    s.commit()
    return {"ok": True}


dist = Path(__file__).resolve().parent.parent / "frontend/dist"
if dist.exists():
    app.mount("/assets", StaticFiles(directory=dist / "assets"))


@app.get("/{path:path}", include_in_schema=False)
def frontend(path: str):
    if path.startswith("api/"):
        fail("Not found", 404)
    return FileResponse(dist / "index.html")


from .schema import document

document(app, KINDS)
