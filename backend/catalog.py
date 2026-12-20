"""Bounded tenant-scoped SQL listings, counts and dashboard time buckets."""

import json
from datetime import datetime, timezone
from sqlalchemy import String, cast, func, or_, Integer, case
from .db import rows, Record as R, Audit, fail, public, Receipt, now, Role
from .intel import LEVELS


def limited(s, u):
    return s.get(Role, u.role).name == "Incident Responder"


def assigned(s, u, table=R):
    # New assignments store the stable account ID. The name fallback migrates existing cases.
    return or_(
        table.data["ownerId"].as_string() == u.id,
        (table.data["ownerId"].as_string().is_(None)) & (table.data["owner"].as_string() == u.name),
    )


def visible(s, u, kind=None):
    q = rows(s, u.org, kind)
    if kind in (None, "notifications", "searches"):
        q = q.filter(
            or_(
                ~R.kind.in_(["notifications", "searches"]),
                R.data["user"].as_string().is_(None),
                R.data["user"].as_string() == u.id,
            )
        )
    if limited(s, u):
        q = q.filter(or_(~R.kind.in_(["alerts", "incidents"]), assigned(s, u)))
        q = q.filter(
            or_(~R.kind.in_(["reports", "schedules"]), R.data["authorId"].as_string() == u.id)
        )
        q = q.filter(or_(R.kind != "notifications", R.data["user"].as_string() == u.id))
    return q


def group_type():
    t = R.data["type"].as_string()
    return case(
        (t.in_(["IPv4", "IPv6"]), "IP addresses"),
        (t.in_(["SHA-1", "SHA-256", "MD5"]), "File hashes"),
        (t == "Domain", "Domains"),
        (t == "URL", "URLs"),
        else_="Other",
    )


def noticed(s, u):
    return {x.notice for x in s.query(Receipt.notice).filter_by(org=u.org, user=u.id)}


def listing(s, u, k, f, page, limit, sort, order):
    audit = k == "audit-logs"
    cls = Audit if audit else R
    q = s.query(Audit).filter_by(org=u.org) if audit else visible(s, u, k)
    cols = {
        c.name: getattr(cls, c.name)
        for c in cls.__table__.columns
        if c.name not in ["data", "org", "unique_key", "deleted"]
    }
    if not audit:
        cols.update(
            {
                key: R.data[key].as_string()
                for key in [
                    "type",
                    "owner",
                    "reputation",
                    "country",
                    "source",
                    "asset",
                    "rule",
                    "task",
                    "author",
                    "health",
                    "platforms",
                    "sectors",
                    "region",
                    "motivation",
                    "category",
                    "priority",
                    "team",
                    "indicator",
                    "event",
                    "endpoint",
                    "start",
                    "end",
                    "tags",
                    "items",
                    "sources",
                ]
            }
        )
        cols.update(
            {
                key: R.data[key].as_integer()
                for key in [
                    "score",
                    "confidence",
                    "matches",
                    "threshold",
                    "first",
                    "last",
                    "success",
                    "total",
                    "poll",
                    "failed",
                    "changed",
                    "added",
                    "progress",
                    "fetched",
                    "count",
                    "next",
                    "days",
                ]
            }
        )
        cols["group"] = group_type()
    search = f.get("q", "").strip().lower()
    if search:
        if len(search) > 2048:
            fail("Search is too long")
        if audit:
            q = q.filter(
                or_(
                    *[
                        func.lower(cast(x, String)).contains(search, autoescape=True)
                        for x in cols.values()
                    ]
                )
            )
        elif f.get("exact"):
            q = q.filter(func.lower(R.name) == search)
        else:
            q = q.filter(
                or_(
                    func.lower(R.name).contains(search, autoescape=True),
                    func.lower(cast(R.data, String)).contains(search, autoescape=True),
                )
            )
    for key in (
        "type",
        "owner",
        "reputation",
        "country",
        "source",
        "asset",
        "rule",
        "task",
        "author",
        "platforms",
        "sectors",
        "region",
        "motivation",
        "category",
        "priority",
        "team",
        "status",
        "severity",
        "group",
        "name",
        "actor",
        "resource",
        "action",
        "result",
    ):
        if key in cols and f.get(key):
            q = q.filter(cols[key] == f[key])
    if not audit:
        for key in ["sources", "tags"]:
            if f.get(key):
                q = q.filter(
                    cast(R.data[key], String).contains(
                        json.dumps(f[key], ensure_ascii=False), autoescape=True
                    )
                )
        if f.get("min"):
            if not f["min"].isdigit() or len(f["min"]) > 3:
                fail("Invalid confidence")
            q = q.filter(cols["confidence"] >= int(f["min"]))
        if f.get("hours"):
            q = q.filter(R.created > now() - 86400)
        if f.get("active"):
            q = q.filter(
                ~R.status.in_(["Closed", "Resolved", "Dismissed", "False Positive"]),
                func.coalesce(R.data["snooze"].as_integer(), 0) <= now(),
            )
    for key in ["after", "before", "seen"]:
        if f.get(key):
            try:
                ts = int(
                    datetime.strptime(f[key], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
                )
            except ValueError:
                fail("Use ISO dates")
            q = q.filter(
                cls.created < ts + 86400
                if key == "before"
                else (cols["last"] if key == "seen" and not audit else cls.created) >= ts
            )
    total = q.count()
    col = cols.get(sort, cls.created)
    if sort == "severity" and not audit:
        col = case({level: i for i, level in enumerate(LEVELS)}, value=R.severity)
    if sort == "alerts" and k == "iocs":
        from sqlalchemy.orm import aliased

        A = aliased(R)
        restricted = limited(s, u)
        col = (
            s.query(func.count(A.id))
            .filter(
                A.org == u.org,
                assigned(s, u, A) if restricted else True,
                A.kind == "alerts",
                A.deleted == 0,
                A.data["ioc"].as_string() == R.id,
            )
            .correlate(R)
            .scalar_subquery()
        )
    sortcol = col.asc() if order == "asc" else col.desc()
    result = q.order_by(sortcol, cls.id).offset((page - 1) * limit).limit(limit)
    data = [
        {c.name: getattr(r, c.name) for c in Audit.__table__.columns} if audit else public(r)
        for r in result
    ]
    if data and k == "iocs":
        ref = R.data["ioc"].as_string()
        counts = dict(
            visible(s, u, "alerts")
            .filter(ref.in_([x["id"] for x in data]))
            .with_entities(ref, func.count())
            .group_by(ref)
            .all()
        )
        for x in data:
            x["alerts"] = counts.get(x["id"], 0)
    if k == "notifications":
        seen = noticed(s, u)
        for x in data:
            if x["id"] in seen:
                x["status"] = "Read"
    if k == "detections":
        statuses = dict(
            visible(s, u, "alerts")
            .filter(R.id.in_([x.get("alert") for x in data]))
            .with_entities(R.id, R.status)
            .all()
        )
        for x in data:
            x["alertStatus"] = statuses.get(x.get("alert"))
    return dict(total=total, items=data)


def summary(s, u, days):
    clock = now()
    ic = visible(s, u, "iocs")
    alerts = visible(s, u, "alerts")
    critical = alerts.filter(R.severity == "Critical")
    cases = visible(s, u, "incidents")
    matches = visible(s, u, "detections")
    period = days * 86400
    recent = ic.filter(R.created > clock - period)

    def ranking(q, col, n=8):
        count = func.count()
        return [
            [key, value]
            for key, value in q.with_entities(col, count)
            .group_by(col)
            .order_by(count.desc())
            .limit(n)
            if key
        ]

    def series(q, window, n, rep=False):
        start = clock - window
        bucket = cast(func.floor(((R.created - start) * n) / window), Integer)
        parts = [bucket, func.count()]
        if rep:
            parts.append(
                func.sum(case((R.data["reputation"].as_string() == "Malicious", 1), else_=0))
            )
        data = [dict(time=int(start + i * window / n), Total=0, Malicious=0) for i in range(n)]
        for row in (
            q.filter(R.created >= start, R.created <= clock).with_entities(*parts).group_by(bucket)
        ):
            item = data[min(n - 1, row[0])]
            item["Total"] += row[1]
            if rep:
                item["Malicious"] += row[2]
        return data

    def metric(q, win, total):
        return dict(
            total=total,
            recent=q.filter(R.created >= clock - win).count(),
            old=q.filter(R.created >= clock - 2 * win, R.created < clock - win).count(),
            spark=series(q, win, 18),
        )

    new = ic.filter(R.created >= clock - 86400).count()
    active = critical.filter(
        R.status.in_(["New", "In Review", "Escalated"]),
        func.coalesce(R.data["snooze"].as_integer(), 0) <= clock,
    )
    malicious = R.data["reputation"].as_string() == "Malicious"
    return dict(
        metrics=[
            metric(ic, period, ic.count()),
            metric(ic, 86400, new),
            metric(critical, period, active.count()),
            metric(cases, period, cases.filter(~R.status.in_(["Closed", "Resolved"])).count()),
        ],
        series=series(ic, period, {1: 24, 7: 56, 30: 60}[days], True),
        countries=ranking(recent, R.data["country"].as_string(), 200),
        types=ranking(ic, group_type()),
        severity=ranking(ic, R.severity),
        average=round(ic.with_entities(func.avg(R.data["score"].as_integer())).scalar() or 0, 1),
        malicious=ranking(ic.filter(malicious), R.data["type"].as_string()),
        origins=ranking(recent.filter(malicious), R.data["country"].as_string()),
        assets=ranking(matches, R.data["asset"].as_string()),
        sources=ranking(matches, R.data["source"].as_string()),
        detections=matches.count(),
        profiles={
            k: ranking(recent, R.data[k].as_string()) for k in ["actor", "campaign", "malware"]
        },
        alertDays=series(alerts, 86400 * 7, 7),
        critical=[public(r) for r in active.order_by(R.created.desc()).limit(5)],
    )
