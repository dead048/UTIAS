import csv
import io
import ipaddress
import json
import math
import re
from datetime import datetime
from urllib.parse import urlsplit, urlunsplit

from fastapi import HTTPException

from .providers import LiveFeed, lookup
from .db import (
    WEIGHTS,
    Observation,
    Org,
    Record,
    add,
    demo,
    digest,
    fail,
    link,
    notify,
    now,
    rows,
    timeline,
)

LEVELS = ["Informational", "Low", "Medium", "High", "Critical"]
TYPES = [
    "IPv4",
    "IPv6",
    "Domain",
    "URL",
    "MD5",
    "SHA-1",
    "SHA-256",
    "Email",
    "Certificate",
    "ASN",
    "CVE",
]
VERDICTS = ["Unknown", "Benign", "Suspicious", "Malicious"]
COUNTRIES = [
    "United States",
    "China",
    "Russia",
    "Germany",
    "Brazil",
    "Netherlands",
    "United Kingdom",
    "India",
    "Canada",
    "Australia",
    "Japan",
    "South Africa",
    "France",
    "Singapore",
    "Mexico",
    "Indonesia",
    "Spain",
    "Sweden",
]


def number(x, low=0, high=100):
    try:
        v = int(x)
    except (ValueError, TypeError):
        fail("Enter a whole number")
    if not low <= v <= high:
        fail(f"Enter a number from {low} to {high}")
    return v


def normalize(value, hint=None):
    v = str(value or "").strip()
    if not v or len(v) > 2048 or re.search(r"[\s\x00-\x1f]", v):
        fail("Enter a valid indicator without spaces")
    l = v.lower()

    def domain(t):
        return len(t) <= 253 and bool(
            re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", t)
        )

    try:
        ip = ipaddress.ip_address(l)
        if "%" in l:
            fail("Remove the interface identifier")
        return str(ip), "IPv" + str(ip.version)
    except ValueError:
        pass
    if re.fullmatch(r"cve-\d{4}-\d{4,}", l):
        return l.upper(), "CVE"
    if re.fullmatch(r"as\d{1,10}", l) and int(l[2:]) <= 4294967295:
        return "AS" + str(int(l[2:])), "ASN"
    if hint == "Certificate" or ":" in l and "://" not in l:
        if re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", l.replace(":", "")):
            return l.replace(":", ""), "Certificate"
    if len(l) in (32, 40, 64) and re.fullmatch("[a-f0-9]+", l):
        return l, {32: "MD5", 40: "SHA-1", 64: "SHA-256"}[len(l)]
    if l.startswith(("http://", "https://")):
        try:
            u = urlsplit(v)
            if not u.hostname or u.username != None or "\\" in v:
                fail("Invalid URL")
            host = u.hostname
            if not domain(host):
                ipaddress.ip_address(host)
            if ":" in host:
                host = "[" + host + "]"
            if u.port and u.port != {"http": 80, "https": 443}[u.scheme]:
                host += ":" + str(u.port)
            return urlunsplit((u.scheme, host, u.path or "/", u.query, "")), "URL"
        except ValueError:
            fail("Invalid URL")
    if re.fullmatch(r"[^@]+@[^@]+", l) and domain(l.split("@")[1]):
        return l, "Email"
    if domain(l.rstrip(".")):
        return l.rstrip("."), "Domain"
    fail("Unsupported or malformed indicator")


def score(d, w):
    rep = {"Malicious": 1, "Suspicious": 0.55, "Unknown": 0.15, "Benign": 0}
    vals = [
        d.get("reliability", 80) / 100,
        min(len(d["sources"]) / 3, 1),
        math.exp(-max(now() - d["first"], 0) / 2592000),
        math.exp(-max(now() - d["last"], 0) / 604800),
        rep[d["reputation"]],
        bool(d.get("malware")),
        bool(d.get("actor")),
        bool(d.get("campaign")),
        bool(d.get("matches")),
        d["confidence"] / 100,
        rep[d["verdict"]],
        LEVELS.index(d["feedSeverity"]) / 4,
    ]
    raw = {k: round(w.get(k, 0) * x * 100 / sum(w.values()), 2) for k, x in zip(WEIGHTS, vals)}
    total = round(sum(raw.values()))
    if d["verdict"] == "Benign":
        raw["Benign override"] = -total
        total = 0
    if d["verdict"] == "Malicious" and total < 80:
        raw["Malicious floor"] = 80 - total
        total = 80
    return min(total, 100), raw


def rescore(s, r):
    points, _ = score(r.data, s.get(Org, r.org).config["weights"])
    r.data["score"] = points
    r.severity = LEVELS[min(points // 20, 4)]


def tags(x):
    if isinstance(x, str):
        x = x.split(",")
    if not isinstance(x, list) or len(x) > 100:
        fail("Use up to 100 tags")
    return sorted(set(str(t).strip()[:64] for t in x if str(t).strip()))


class DemoProvider:
    name = "UTIAS simulator"
    supported = TYPES
    timeout = 10
    rate = 60

    def __init__(self, source=None):
        self.source = source

    def search(self, value):
        return self.enrich(*normalize(value))

    def enrich(self, v, t):
        n = int(digest(v)[:10], 16)
        return dict(
            provider="Demo Mode",
            country=COUNTRIES[n % len(COUNTRIES)],
            city=[
                "Seattle",
                "Shanghai",
                "Moscow",
                "Berlin",
                "São Paulo",
                "Amsterdam",
                "London",
                "Mumbai",
                "Toronto",
                "Sydney",
                "Tokyo",
                "Cape Town",
                "Paris",
                "Singapore",
                "Mexico City",
                "Jakarta",
                "Madrid",
                "Stockholm",
            ][n % 18],
            asn="AS" + str(64512 + n % 300),
            organization="Example Networks " + str(n % 12),
            isp="Demo Transit",
            hosting="Example Cloud",
            dns=f"192.0.2.{n % 250 + 1}",
            whois="Synthetic registry • privacy protected",
            tls="Demo CA " + str(n % 17),
            http="200 OK" if t == "URL" else "N/A",
            redirects="None",
            reference="SIM-" + digest(v)[:8],
            reputation=VERDICTS[n % 4],
            confidence=70 + n % 31,
        )

    def fetch(self):
        d = self.source.data
        base = d.get("total", 0)
        return [
            {
                "value": f"signal-{self.source.id[:5]}-{base + i}.example",
                "confidence": 80 + i % 20,
                "tags": ["feed"],
            }
            for i in range(20)
        ]

    def test(self):
        return "Demo Mode · provider available"


def parse_feed(raw):
    if raw.lstrip().startswith(("[", "{")):
        obj = json.loads(raw)
        if isinstance(obj, dict):
            for k in ("objects", "Attribute", "data", "urls", "indicators", "results", "response"):
                if k in obj:
                    obj = obj[k]
                    break
        if not isinstance(obj, list):
            fail("Expected a list of indicators")
    else:
        obj = list(csv.DictReader(io.StringIO(raw)))
    out = []
    for row in obj:
        if isinstance(row, str):
            row = {"value": row}
        if not isinstance(row, dict):
            continue
        pattern = re.fullmatch(
            r"\[\s*[a-zA-Z0-9_.:\-']+\s*=\s*'([^']+)'\s*\]", str(row.get("pattern", "")).strip()
        )
        if row.get("pattern") and not pattern:
            continue
        value = next(
            (
                row[k]
                for k in (
                    "value",
                    "name",
                    "ioc",
                    "url",
                    "sha256_hash",
                    "ip",
                    "domain",
                    "observable_value",
                )
                if row.get(k)
            ),
            pattern[1] if pattern else "",
        )
        if pattern:
            value = pattern[1]
        context = {
            k: str(row[k])[:500]
            for k in (
                "country",
                "city",
                "asn",
                "organization",
                "isp",
                "hosting",
                "dns",
                "whois",
                "tls",
                "http",
                "redirects",
                "reference",
                "malware",
                "campaign",
                "actor",
            )
            if row.get(k)
        }
        out.append(
            dict(
                value=value,
                confidence=row.get("confidence") or 80,
                tags=row.get("tags") or [],
                reputation=str(row.get("reputation") or "Unknown").title(),
                context=context,
            )
        )
    return out


def provider(r):
    if r.data.get("endpoint") and not demo:
        return LiveFeed(r)
    if not demo:
        fail("Choose an approved feed")
    return DemoProvider(r)


def observe(s, r, name, metadata):
    s.flush()
    s.add(Observation(org=r.org, indicator=r.id, source=name, details=metadata))


def enrich(s, r, user):
    d = r.data
    ctx = d.get("context", {})
    if demo and not ctx:
        e = DemoProvider().enrich(r.name, d["type"])
        d.update(
            enrichment=e,
            enriched=now(),
            country=e["country"],
            reputation=e["reputation"],
            confidence=e["confidence"],
        )
        observe(s, r, e["provider"], e)
    else:
        checks = lookup(r.name, d["type"]) if not demo else []
        for row in checks:
            observe(s, r, row["provider"], row)
        if not ctx and not checks:
            fail("No provider for this type. Configure a reputation feed or a supported vendor.")
        signals = [x for x in checks if x.get("reputation") in ("Suspicious", "Malicious")]
        if signals:
            best = max(signals, key=lambda x: (x["reputation"] == "Malicious", x["confidence"]))
            d.update(
                reputation=best["reputation"],
                confidence=best["confidence"],
                sources=sorted(set(d["sources"] + [x["provider"] for x in signals])),
            )
        context = dict(ctx)
        for row in checks:
            context.update(
                {
                    k: v
                    for k, v in row.items()
                    if k not in ["provider", "reputation", "confidence", "checked", "status"] and v
                }
            )
        d.update(
            {k: context[k] for k in ["country", "campaign", "malware", "actor"] if context.get(k)}
        )
        e = dict(
            context,
            provider="Passive reputation" if checks else "Feed observations",
            reputation=d["reputation"],
            confidence=d["confidence"],
        )
        for x in checks:
            e[x["provider"]] = x["status"] + " · " + x.get("reputation", "Unknown")
        d.update(enrichment=e, enriched=now())
    rescore(s, r)
    timeline(s, r, "Enriched · " + e["reputation"], f"{e['provider']} · score {d['score']}", user)
    if not demo:
        check_watch(s, r)


def upsert(s, o, p, source="Manual", actor="System"):
    v, t = normalize(p.get("value") or p.get("name"), p.get("type"))
    if p.get("type") and p["type"] not in ["Auto", t]:
        fail("Indicator does not match the selected type")
    key = digest(t + v)
    r = rows(s, o, "iocs").filter_by(unique_key=key).first()
    new = r is None
    conf = number(p.get("confidence", 80))
    rep = p.get("reputation", "Unknown")
    if rep not in VERDICTS:
        fail("Invalid reputation")
    items = tags(p.get("tags", []))
    if new:
        r = add(
            s,
            o,
            "iocs",
            v,
            key=key,
            type=t,
            confidence=conf,
            reputation=rep,
            verdict="Unknown",
            sources=[source],
            tags=items,
            first=now(),
            last=now(),
            feedSeverity=p.get("severity") if p.get("severity") in LEVELS else "Medium",
            matches=0,
        )
    else:
        r.data.update(
            last=now(),
            sources=sorted(set(r.data["sources"] + [source])),
            tags=tags(items + r.data["tags"]),
        )
    if actor == "Ingestion" and source not in ("Manual", "Upload"):
        feed = rows(s, o, "data-sources").filter_by(name=source).first()
        if feed:
            r.data["reliability"] = feed.data.get("reliability", 80)
        if rep != "Unknown":
            r.data.update(reputation=rep, confidence=conf)
        ctx = p.get("context") or {}
        if ctx:
            r.data["context"] = ctx
            r.data.update(
                {k: ctx[k] for k in ["country", "actor", "campaign", "malware"] if k in ctx}
            )
            r.data.update(enrichment=dict(ctx, provider=source), enriched=now())
    observe(
        s,
        r,
        source,
        dict(
            confidence=conf,
            reputation=rep,
            context=p.get("context")
            if actor == "Ingestion" and source not in ("Upload", "Manual")
            else None,
        ),
    )
    rescore(s, r)
    timeline(s, r, "Created" if new else "Observation", source, actor)
    if r.severity == "Critical":
        notify(s, o, "Critical IOC · " + v, r)
    check_watch(s, r)
    return r, new


def import_batch(s, o, items, source, actor):
    if not isinstance(items, list) or not 1 <= len(items) <= 2000:
        fail("Provide 1–2,000 indicators")
    result = dict(fetched=len(items), added=0, changed=0, failed=0, skipped=0, errors=[])
    for i, p in enumerate(items):
        try:
            if isinstance(p, str):
                p = {"value": p}
            if not isinstance(p, dict):
                fail("Expected an object")
            r, new = upsert(s, o, p, source, actor)
            result["added" if new else "changed"] += 1
        except HTTPException as e:
            result["failed"] += 1
            if len(result["errors"]) < 20:
                result["errors"].append(f"Row {i + 1}: {e.detail}")
    return result


def make_alert(
    s,
    r,
    title,
    asset="",
    rule="Analyst review",
    source="Manual",
    severity=None,
    description="",
    owner="",
):
    a = add(
        s,
        r.org,
        "alerts",
        title,
        "New",
        severity or r.severity,
        ioc=r.id,
        indicator=r.name,
        type=r.data["type"],
        confidence=r.data["confidence"],
        asset=asset,
        rule=rule,
        source=source,
        description=description,
        owner=owner,
    )
    link(s, r, a, "Alert")
    timeline(s, a, "Alert opened", title)
    timeline(s, r, "Alert", title)
    if a.severity == "Critical":
        notify(s, r.org, "Critical alert · " + title, a)
    return a


def check_watch(s, r, asset=""):
    if r.status != "Active" or r.data["verdict"] == "Benign":
        return
    for w in rows(s, r.org, "watchlists").filter_by(status="Active"):
        candidates = [
            r.id,
            r.name,
            asset,
            r.data.get("actor"),
            r.data.get("malware"),
            r.data.get("campaign"),
        ]
        if w.data["items"]:
            candidates.extend(
                x.id
                for x in rows(s, r.org).filter(
                    Record.kind.in_(["actors", "malware", "campaigns"]),
                    Record.name.in_([v for v in candidates[3:] if v]),
                )
            )
        if r.data["score"] >= w.data["threshold"] and any(
            x and x in w.data["items"] for x in candidates
        ):
            w.data["matches"] = w.data.get("matches", 0) + 1
            timeline(s, w, "Matched", r.name)
            link(s, w, r, "Watch match")
            if w.data.get("notify", True):
                notify(s, r.org, "Watchlist match · " + w.name, r)
            a = make_alert(s, r, w.name + " match", asset, "Watchlist", w.name)
            a.data["watch"] = w.id


def detect(s, o, p, actor):
    events = p.get("events", [])
    if not isinstance(events, list) or not 1 <= len(events) <= 5000:
        fail("Provide 1–5,000 telemetry events")
    matches = []
    if not isinstance(p.get("source", ""), str):
        fail("Invalid log source")
    for e in events:
        if not isinstance(e, dict):
            fail("Event must be an object")
        try:
            v, t = normalize(e.get("value"), e.get("type"))
        except HTTPException:
            continue
        r = rows(s, o, "iocs").filter_by(unique_key=digest(t + v)).first()
        rule = "Exact match"
        if not r and t in ("URL", "Email"):
            host = urlsplit(v).hostname if t == "URL" else v.rsplit("@", 1)[-1]
            r = rows(s, o, "iocs").filter_by(unique_key=digest("Domain" + host)).first()
            rule = "Exact host match"
        if not r:
            continue
        asset = str(e.get("asset") or "Unknown")[:150]
        source = str(p.get("source", "Internal logs"))[:100]
        r.data.update(last=now(), matches=r.data.get("matches", 0) + 1)
        r.data["asset"] = asset
        rescore(s, r)
        a = None
        if (
            r.status == "Active"
            and r.data["score"] >= s.get(Org, o).config["threshold"]
            and r.data["verdict"] != "Benign"
        ):
            a = make_alert(s, r, "Internal IOC match", asset, rule, source)
        d = add(
            s,
            o,
            "detections",
            v,
            "Matched" if a else "Observed",
            r.severity,
            ioc=r.id,
            asset=asset,
            source=source,
            rule=rule,
            timestamp=str(e.get("timestamp") or datetime.now().isoformat())[:60],
            event=str(e.get("event") or source)[:100],
            confidence=r.data["confidence"],
            score=r.data["score"],
            alert=a.id if a else "",
        )
        link(s, d, r, "Detection")
        timeline(s, r, "Internal match", asset, actor)
        if a:
            link(s, d, a, "Alert")
        prior = (
            rows(s, o, "detections")
            .filter(
                Record.id != d.id,
                Record.data["asset"].as_string() == asset,
                Record.created >= now() - 86400,
            )
            .order_by(Record.created.desc())
            .limit(12)
        )
        if asset != "Unknown":
            for other in prior:
                if other.data.get("ioc") == r.id:
                    continue
                previous = rows(s, o, "iocs").filter_by(id=other.data.get("ioc")).first()
                if previous:
                    link(s, r, previous, "Same asset within 24h", 82)
        check_watch(s, r, asset)
        matches.append(d.id)
    return dict(fetched=len(events), matches=len(matches), ids=matches)
