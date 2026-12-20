import re
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

from .auth import allow, issue, password, revoke
from .db import (
    PERMISSIONS,
    WEIGHTS,
    Audit,
    Edge,
    Org,
    Record,
    Role,
    Receipt,
    Snapshot,
    Token,
    User,
    add,
    demo,
    fail,
    get,
    link,
    notify,
    now,
    public,
    rows,
    timeline,
    uid,
)
from .intel import LEVELS, VERDICTS, enrich, make_alert, number, provider, rescore, tags, upsert
from .reports import REPORTS, generate
from .worker import queue
from .catalog import visible, limited

KINDS = {
    "iocs": "intel",
    "actors": "intel",
    "malware": "intel",
    "campaigns": "intel",
    "alerts": "alerts",
    "incidents": "incidents",
    "watchlists": "watch",
    "data-sources": "sources",
    "jobs": "sources",
    "reports": "reports",
    "schedules": "reports",
    "detections": "detect",
    "notifications": "read",
    "searches": "read",
}
STATUS = {
    "alerts": ["New", "In Review", "Escalated", "Resolved", "Dismissed", "False Positive"],
    "incidents": [
        "Open",
        "Investigating",
        "Contained",
        "Eradication in Progress",
        "Recovery in Progress",
        "Resolved",
        "Closed",
    ],
    "iocs": ["Active", "Suppressed", "Archived"],
    "campaigns": ["Active", "Paused", "Completed"],
    "data-sources": ["Enabled", "Disabled"],
    "watchlists": ["Active", "Paused"],
    "notifications": ["Unread", "Read"],
    "detections": ["Matched", "Observed", "False Positive"],
    "schedules": ["Active", "Paused"],
}


def canread(s, u, k):
    if k in ["users", "roles", "keys", "settings"]:
        allow(s, u, "admin")
    elif k == "audit-logs":
        allow(s, u, "audit")
    elif k in ["jobs", "data-sources"]:
        allow(s, u, "sources")
    elif k not in KINDS:
        fail("Unknown collection", 404)


def accessible(s, u, k, i):
    canread(s, u, k)
    r = visible(s, u, k).filter_by(id=i).first() or fail("Record unavailable", 404)
    if r.kind in ["notifications", "searches"] and r.data.get("user") not in [None, u.id]:
        fail("Private record", 403)
    return r


def listdata(s, u, k):
    canread(s, u, k)
    o = u.org
    if k == "users":
        return [
            dict(
                id=r.id,
                name=r.name,
                email=r.email,
                role=r.role,
                active=bool(r.active),
                last=r.last,
                status="Enabled" if r.active else "Disabled",
                created=r.created,
            )
            for r in s.query(User).filter_by(org=o)
        ]
    if k == "roles":
        return [
            dict(
                id=r.id,
                name=r.name,
                permissions=r.permissions,
                builtin=r.builtin,
                created=r.created,
            )
            for r in s.query(Role).filter_by(org=o)
        ]
    if k == "keys":
        return [
            dict(id=r.id, name=r.name, user=r.user, expires=r.expires, created=r.created)
            for r in s.query(Token).filter_by(org=o, kind="key", user=u.id)
        ]
    if k == "audit-logs":
        return [
            {c.name: getattr(r, c.name) for c in Audit.__table__.columns}
            for r in s.query(Audit).filter_by(org=o).order_by(Audit.created.desc())
        ]
    return [
        public(r)
        for r in rows(s, o, k).order_by(Record.created.desc())
        if k not in ["notifications", "searches"]
        or not r.data.get("user")
        or r.data["user"] == u.id
    ]


def clean(p, key="name", length=240):
    v = p.get(key)
    if not isinstance(v, str) or not v.strip() or len(v) > length:
        fail(f"Provide {key} (1–{length} characters)")
    return v.strip()


def settings(s, u, p):
    o = s.get(Org, u.org)
    if "name" in p:
        o.name = clean(p)
    for key, lim in {
        "threshold": (0, 100),
        "retention": (1, 3650),
        "retries": (0, 10),
        "poll": (1, 43200),
        "maxUpload": (1, 8),
        "attempts": (2, 20),
        "rate": (30, 10000),
    }.items():
        if key in p:
            o.config[key] = number(p[key], *lim)
    if "weights" in p:
        w = {k: number(p["weights"].get(k)) for k in WEIGHTS}
        if not sum(w.values()):
            fail("Choose at least one positive weight")
        if w != o.config["weights"]:
            o.config["weights"] = w
            for r in rows(s, u.org, "iocs"):
                rescore(s, r)
    if p.get("logo"):
        if (
            not isinstance(p["logo"], str)
            or len(p["logo"]) > 140000
            or not re.fullmatch(
                r"data:image/(png;base64,iVBORw0KGgo|jpeg;base64,/9j/)[a-zA-Z0-9+/=]+", p["logo"]
            )
        ):
            fail("Invalid logo")
    if p.get("defaultSeverity", "Medium") not in LEVELS:
        fail("Invalid severity")
    if "timezone" in p:
        try:
            ZoneInfo(p["timezone"])
        except Exception:
            fail("Use an IANA time zone")
    for key in [
        "timezone",
        "defaultSeverity",
        "reportTitle",
        "notifications",
        "dateFormat",
        "logo",
    ]:
        if key in p:
            o.config[key] = p[key]
    return {"ok": True}


def admin(s, u, k, i, p, action):
    allow(s, u, "admin")
    o = u.org
    if k == "settings":
        return settings(s, u, p)
    if k == "keys":
        if action == "delete":
            key = s.query(Token).filter_by(org=o, user=u.id, kind="key", id=i).first() or fail(
                "Key unavailable"
            )
            s.delete(key)
            return {"ok": True}
        return {"token": issue(s, u, "key", 90 * 86400, clean(p))}
    cls = User if k == "users" else Role
    item = (
        (s.query(cls).filter_by(org=o, id=i).first() or fail("Not found", 404))
        if i
        else cls(org=o, id=uid())
    )
    if k == "roles":
        if item.name in ("Super Administrator", "Incident Responder"):
            fail("This system role is protected")
        if action == "delete":
            if item.builtin or s.query(User).filter_by(role=i).first():
                fail("Only unused custom roles can be deleted")
            s.delete(item)
            return {"ok": True}
        perms = p.get("permissions", item.permissions)
        if not isinstance(perms, list) or not set(perms) <= set(PERMISSIONS):
            fail("Unknown permissions")
        item.permissions = sorted(set(perms + ["read"]))
        item.name = clean(p) if "name" in p or not i else item.name
    else:
        if u.id == i and (
            action in ["delete", "reset", "logout"]
            or p.get("active") == False
            or p.get("role", u.role) != u.role
        ):
            fail("Use another administrator for this change")
        if action in ["delete", "logout", "reset"]:
            if action == "delete":
                item.active = 0
            if action == "reset":
                item.password = password(p.get("password"))
                item.must = 1
                item.fails = item.locked = 0
            revoke(s, item)
        else:
            rid = p.get("role", item.role)
            if not s.query(Role).filter_by(org=o, id=rid).first():
                fail("Select a role")
            if not i:
                item.password = password(p.get("password"))
                item.must = 1
                notify(s, o, "Welcome to UTIAS", user=item.id)
            if i and (rid != item.role or p.get("active") == False):
                revoke(s, item)
            item.role = rid
            item.active = int(bool(p.get("active", item.active if i else True)))
            if not i or "name" in p:
                item.name = clean(p)
            if not i or "email" in p:
                item.email = clean(p, "email").lower()
            if not re.fullmatch(r"[^\s@]+@[^@\s]+\.[^@\s]+", item.email):
                fail("Enter a valid email")
    if (
        k == "users"
        and s.query(User).filter(User.org == o, User.name == item.name, User.id != item.id).first()
    ):
        fail("Choose a unique display name")
    s.add(item)
    return {"id": item.id}


FIELDS = {
    "actors": "aliases description region motivation sectors confidence references tags",
    "malware": "aliases description category platforms techniques references firstSeen lastSeen tags",
    "campaigns": "description start end sectors regions confidence references tags",
    "incidents": "description owner assets team priority type resolution source containment remediation",
    "alerts": "owner description asset rule source snooze",
    "watchlists": "items threshold notify description",
    "data-sources": "type poll endpoint reliability",
    "iocs": "tags confidence reputation",
    "searches": "query",
}


def fields(s, u, k, p, r=None):
    d = {x: p[x] for x in FIELDS.get(k, "").split() if x in p}
    for x, v in d.items():
        if x in ("confidence", "reliability", "threshold"):
            d[x] = number(v)
        elif x == "tags":
            d[x] = tags(v)
        elif x == "snooze":
            d[x] = number(v, 0, 2147483647)
        elif x == "items":
            if not isinstance(v, list) or not all(isinstance(t, str) for t in v):
                fail("Invalid watchlist")
            d[x] = list(dict.fromkeys(v))
        elif x == "poll":
            d[x] = number(v, 1, 43200)
        elif x == "notify":
            d[x] = bool(v)
        elif not isinstance(v, str) or len(v) > 8000:
            fail("Invalid " + x)
    if (
        "owner" in d
        and d["owner"]
        and not s.query(User).filter_by(org=u.org, name=d["owner"], active=1).first()
    ):
        fail("Unknown analyst")
    if k in ("alerts", "incidents") and "owner" in d:
        owner = (
            s.query(User).filter_by(org=u.org, name=d["owner"], active=1).first()
            if d["owner"]
            else None
        )
        d["ownerId"] = owner.id if owner else ""
    if k == "data-sources":
        alias = d.get("endpoint", r.data.get("endpoint") if r else "")
        if alias and not re.fullmatch("[A-Z][A-Z0-9_]{0,39}", alias):
            fail("Enter a configured uppercase feed alias")
        if demo and alias:
            fail("Live feeds require a non-demo installation")
        if not alias and not demo:
            fail("Configure a feed alias")
    if "reputation" in d and d["reputation"] not in VERDICTS:
        fail("Invalid reputation")
    if k in STATUS and p.get("status", STATUS[k][0]) not in STATUS[k]:
        fail("Invalid status")
    if p.get("severity") and p["severity"] not in LEVELS:
        fail("Invalid severity")
    return d


def associate(s, u, r, ids):
    if not isinstance(ids, list) or len(ids) > 100:
        fail("Select up to 100 related records")
    for i in ids:
        z = visible(s, u).filter_by(id=i).first() or fail("Record unavailable", 404)
        if z.kind not in [
            "actors",
            "malware",
            "campaigns",
            "iocs",
            "incidents",
            "alerts",
            "detections",
        ]:
            fail("Invalid association")
        link(s, r, z, "Associated")
        if z.kind == "alerts" and r.kind == "incidents":
            allow(s, u, "alerts")
            z.data["incident"] = r.id
            z.status = "Escalated"
            timeline(s, z, "Escalated", r.name, u.name)
            if z.data.get("ioc"):
                link(s, r, get(s, u.org, "iocs", z.data["ioc"]), "Incident")
        if z.kind == "iocs" and r.kind in ["actors", "malware", "campaigns"]:
            z.data[{"actors": "actor", "malware": "malware", "campaigns": "campaign"}[r.kind]] = (
                r.name
            )
            rescore(s, z)
        timeline(s, z, "Linked", r.name, u.name)
        timeline(s, r, "Linked", z.name, u.name)


def create(s, u, k, p):
    o = u.org
    allow(s, u, KINDS[k])
    if k == "iocs":
        return upsert(s, o, p, actor=u.name)[0]
    p.pop("_scope", None)
    if k in ("reports", "schedules"):
        if limited(s, u):
            if p.get("type") not in ("Alert summary", "Incident report"):
                fail("Responders can report on assigned alerts and incidents only")
            p["_scope"] = u.id
        if p.get("type") == "Data-source health":
            allow(s, u, "sources")
    if k == "reports":
        if p.get("name"):
            clean(p)
        if p.get("sections") and (
            not isinstance(p["sections"], list)
            or not all(x in ["Summary", "Risk", "Records"] for x in p["sections"])
        ):
            fail("Invalid sections")
        return generate(s, o, p, u.name)
    name = clean(p, "title" if p.get("title") else "name")
    if k == "schedules":
        days = number(p.get("days"), 1, 365)
        if p.get("type") not in REPORTS:
            fail("Invalid report")
        if p.get("email") and p["email"] != u.email:
            fail("Scheduled delivery is limited to your own address")
        return add(s, o, k, name, spec=p, authorId=u.id, days=days, next=now() + days * 86400)
    if k not in FIELDS:
        fail("Unsupported action")
    if k in ("alerts", "incidents") and limited(s, u) and not p.get("owner"):
        p["owner"] = u.name
    d = fields(s, u, k, p)
    if k == "alerts":
        i = get(s, o, "iocs", p.get("ioc"))
        created = make_alert(
            s,
            i,
            name,
            d.get("asset", ""),
            d.get("rule") or "Analyst review",
            d.get("source") or "Manual",
            p.get("severity"),
            d.get("description", ""),
            d.get("owner", ""),
        )
        created.data["ownerId"] = d.get("ownerId", "")
        if d.get("ownerId"):
            notify(s, o, "Alert assigned · " + name, created, user=d["ownerId"])
        return created
    if k == "data-sources":
        d = dict(
            {
                "poll": s.get(Org, o).config["poll"],
                "total": 0,
                "health": "Not synced",
                "endpoint": "",
                "type": "Demo",
            },
            **d,
        )
    if k == "watchlists":
        d = dict({"threshold": 0, "items": [], "matches": 0, "notify": True}, **d)
    if k == "searches":
        d["user"] = u.id
    r = add(
        s,
        o,
        k,
        name,
        p.get("status", STATUS.get(k, ["Active"])[0]),
        p.get("severity")
        or (s.get(Org, o).config["defaultSeverity"] if k == "incidents" else None),
        **d,
    )
    s.flush()
    associate(s, u, r, p.get("links", []))
    timeline(s, r, "Created", name, u.name)
    if d.get("owner"):
        notify(s, o, "Incident assigned to " + d["owner"], r, user=d["ownerId"])
    return r


def update(s, u, r, p, action):
    k = r.kind
    o = u.org
    allow(s, u, KINDS[k])
    if k == "notifications":
        if action != "edit" or p.get("status") != "Read":
            fail("Only read receipts allowed")
        if not s.query(Receipt).filter_by(org=o, user=u.id, notice=r.id).first():
            s.add(Receipt(org=o, user=u.id, notice=r.id))
        return r
    if action == "delete":
        if k == "iocs":
            allow(s, u, "delete")
        if k not in ["searches", "reports", "schedules", "iocs", "watchlists", "data-sources"]:
            fail("Deletion unavailable")
        r.deleted = 1
        r.unique_key = None
        if k == "reports":
            s.query(Snapshot).filter_by(report=r.id, org=o).delete()
    elif action in ["notes", "timeline", "evidence", "remediation", "feedback"]:
        timeline(s, r, action.title(), clean(p, "body", 8000), u.name)
        if action == "feedback":
            r.data["feedback"] = "False positive"
    elif action == "escalate" and k == "alerts":
        if r.data.get("incident"):
            fail("Already linked to an incident")
        return create(
            s,
            u,
            "incidents",
            dict(
                name=p.get("name") or r.name,
                description=r.data.get("description", ""),
                assets=r.data.get("asset", ""),
                source=r.data.get("source", ""),
                priority="P1" if r.severity == "Critical" else "P2",
                owner=p.get("owner", ""),
                severity=r.severity,
                links=[r.id],
            ),
        )
    elif action == "enrich" and k == "iocs":
        enrich(s, r, u.name)
    elif action == "verdict" and k == "iocs":
        if p.get("verdict") not in VERDICTS:
            fail("Choose a verdict")
        r.data["verdict"] = p["verdict"]
        rescore(s, r)
        timeline(s, r, "Verdict", p["verdict"], u.name)
    elif action == "tags" and k == "iocs":
        r.data["tags"] = tags(r.data.get("tags", []) + tags(p.get("tags", [])))
        timeline(s, r, "Tags", ", ".join(r.data["tags"]), u.name)
    elif action == "sync" and k == "data-sources":
        return queue(s, o, r)
    elif action == "test" and k == "data-sources":
        try:
            r.data["test"] = provider(r).test()
        except Exception:
            fail("Feed unavailable. Check the configured alias, credentials and format.")
    elif action in ("cancel", "retry") and k == "jobs":
        if action == "cancel" and r.status == "Queued":
            r.status = "Cancelled"
        elif action == "retry" and r.status in ["Failed", "Cancelled"]:
            r.status = "Queued"
            r.data.update(attempt=0, retry=0, deadLetter=False)
        else:
            fail("Job status changed")
    elif action in ["edit", "assign", "resolve", "close"] and k in [
        *FIELDS,
        "notifications",
        "detections",
        "schedules",
    ]:
        if action == "resolve":
            p["status"] = "Resolved"
        if action == "close":
            p["status"] = "Closed"
        d = fields(s, u, k, p, r)
        if "name" in p and k in FIELDS and k != "iocs":
            r.name = clean(p)
        if p.get("status") and k in STATUS:
            r.status = p["status"]
        if p.get("severity") and k in ["alerts", "incidents"]:
            r.severity = p["severity"]
        if d.get("owner") and d["owner"] != r.data.get("owner"):
            notify(s, o, r.name + " assigned to " + d["owner"], r, user=d["ownerId"])
        r.data.update(d)
        if k == "iocs":
            rescore(s, r)
        if k in ("incidents", "campaigns", "actors", "malware", "iocs"):
            associate(s, u, r, p.get("links", []))
        if k == "detections" and r.status == "False Positive" and r.data.get("alert"):
            allow(s, u, "alerts")
            a = accessible(s, u, "alerts", r.data["alert"])
            a.status = "False Positive"
            timeline(s, a, "False positive", "Detection reviewed", u.name)
        timeline(
            s,
            r,
            "Updated",
            ", ".join(
                f"{x}: {str(p[x])[:240]}" for x in p if x in [*d, "status", "severity", "name"]
            ),
            u.name,
        )
    else:
        fail("Action unavailable")
    return r


def related(s, u, r):
    q = s.query(Edge).filter(Edge.org == u.org, (Edge.a == r.id) | (Edge.b == r.id))
    edges = {e.a if e.b == r.id else e.b: (e.reason, e.confidence) for e in q}
    found = []
    for x in visible(s, u).filter(Record.id.in_(edges)):
        reason, c = edges[x.id]
        found.append(
            dict(id=x.id, name=x.name, kind=x.kind, reason=reason, confidence=c, created=x.created)
        )
    if r.kind == "iocs":
        d = r.data
        for k, name in [
            ("actors", d.get("actor")),
            ("campaigns", d.get("campaign")),
            ("malware", d.get("malware")),
        ]:
            if name:
                z = rows(s, u.org, k).filter_by(name=name).first()
                if z and z.id not in edges:
                    found.append(
                        dict(
                            id=z.id,
                            name=z.name,
                            kind=k,
                            reason="Profile",
                            confidence=95,
                            created=z.created,
                        )
                    )

        def host(r):
            if r.data["type"] == "URL":
                return urlsplit(r.name).hostname
            if r.data["type"] == "Domain":
                return r.name
            if r.data["type"] == "Email":
                return r.name.split("@")[-1]

        hostname = host(r)
        candidates = rows(s, u.org, "iocs").filter(Record.id != r.id)
        terms = [Record.created.between(r.created - 600, r.created + 600)]
        for field in ["actor", "malware", "campaign", "asset"]:
            if d.get(field):
                terms.append(Record.data[field].as_string() == d[field])
        for field in ["dns", "tls", "asn"]:
            value = d.get("enrichment", {}).get(field)
            if value and not (field == "dns" and "records in provider history" in str(value)):
                terms.append(Record.data["enrichment"][field].as_string() == value)
        if hostname:
            terms.append(Record.name.contains(hostname, autoescape=True))
        from sqlalchemy import or_

        primary = candidates.filter(or_(*terms)).order_by(Record.created.desc()).limit(300).all()
        fallback = candidates.order_by(Record.created.desc()).limit(150).all()
        for x in dict.fromkeys(primary + fallback):
            if x.id in edges:
                continue
            t = x.data
            reasons = [
                (k.title(), 90)
                for k in ["actor", "malware", "campaign", "asset"]
                if d.get(k) and d[k] == t.get(k)
            ]
            reasons += [
                (k.upper(), 92)
                for k in ["dns", "tls", "asn"]
                if d.get("enrichment", {}).get(k)
                and not (k == "dns" and "records in provider history" in str(d["enrichment"][k]))
                and d["enrichment"][k] == t.get("enrichment", {}).get(k)
            ]
            if hostname and hostname == host(x):
                reasons.append(("Domain", 93))
            if set(d["tags"]) & set(t["tags"]):
                reasons.append(("Tag", 65))
            if set(d["sources"]) & set(t["sources"]):
                reasons.append(("Source", 35))
            if abs(x.created - r.created) < 600:
                reasons.append(("Time", 25))
            if reasons:
                found.append(
                    dict(
                        id=x.id,
                        name=x.name,
                        kind=x.kind,
                        reason=" + ".join(z[0] for z in reasons),
                        confidence=min(99, reasons[0][1] + 2 * len(reasons)),
                        created=x.created,
                    )
                )
        found = sorted(found, key=lambda e: -e["confidence"])[:60]
    return found
