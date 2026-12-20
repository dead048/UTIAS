import csv
import io
import json
from datetime import datetime, timezone

from fastapi.responses import Response
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen.canvas import Canvas

from .db import Event, Org, Record, Snapshot, add, fail, notify, now, public, rows
from .intel import LEVELS

REPORTS = {
    "IOC summary": "iocs",
    "Threat landscape": "iocs",
    "Alert summary": "alerts",
    "Incident report": "incidents",
    "Data-source health": "data-sources",
    "Executive summary": "alerts",
    "Watchlist activity": "watchlists",
    "Internal detection": "detections",
    "Campaign report": "campaigns",
    "Threat actor report": "actors",
    "Malware profile": "malware",
}


def stamp(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def snapshot(s, o, p):
    kind = REPORTS.get(p.get("type"))
    if not kind:
        fail("Choose a report type")
    q = rows(s, o, kind).order_by(Record.created.desc())
    if p.get("_scope"):
        from .catalog import assigned
        from .db import User

        owner = s.query(User).filter_by(id=p["_scope"], org=o, active=1).first() or fail(
            "Account unavailable"
        )
        q = q.filter(assigned(s, owner))
    if p.get("target"):
        q = q.filter_by(id=p["target"])
    if p.get("severity"):
        q = q.filter_by(severity=p["severity"])
    for key in ("start", "end"):
        if p.get(key):
            try:
                t = int(
                    datetime.strptime(p[key], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
                )
            except ValueError:
                fail("Invalid date")
            q = q.filter(Record.created >= t if key == "start" else Record.created < t + 86400)
    if p.get("start") and p.get("end") and p["end"] < p["start"]:
        fail("End date precedes start")
    records = [public(x) for x in q]
    if p.get("target") and records:
        records[0]["timeline"] = [
            f"{stamp(x.created)} {x.actor} · {x.title} {x.body}"
            for x in s.query(Event).filter_by(org=o, record=p["target"]).order_by(Event.created)
        ]
    counts = {k: sum(x["severity"] == k for x in records) for k in LEVELS}
    high = counts["Critical"] + counts["High"]
    return dict(
        title=p.get("name") or p["type"],
        organization=s.get(Org, o).name,
        generated=stamp(now()),
        filters={k: p[k] for k in ["type", "start", "end", "target", "severity"] if p.get(k)},
        summary=f"{len(records):,} records in scope. {high:,} rated high or critical. {sum(x['status'] in ['Open', 'New'] for x in records):,} awaiting triage.",
        recommendation="Review high-risk records first. Validate source confidence and assign owners for unresolved cases."
        if high
        else "Verify source coverage and review any unresolved records.",
        counts=counts,
        rows=records,
        sections=p.get("sections") or ["Summary", "Risk", "Records"],
    )


def generate(s, o, p, actor):
    data = snapshot(s, o, p)
    r = add(
        s,
        o,
        "reports",
        data["title"],
        "Ready",
        type=p["type"],
        author=actor,
        authorId=p.get("_scope"),
        count=len(data["rows"]),
        filters=data["filters"],
    )
    s.add(Snapshot(org=o, report=r.id, content=data))
    notify(s, o, "Report ready · " + r.name, r)
    return r


def safe(x):
    v = (
        json.dumps(x, ensure_ascii=False)
        if isinstance(x, (dict, list))
        else str(x if x is not None else "")
    )
    return "'" + v if v.lstrip().startswith(("=", "+", "-", "@")) else v


def download(data, fmt):
    if fmt == "json":
        out = json.dumps(data, indent=2).encode()
    elif fmt == "csv":
        stream = io.StringIO()
        cols = list(dict.fromkeys(k for r in data["rows"] for k in r)) or ["name"]
        w = csv.DictWriter(stream, cols)
        w.writeheader()
        for r in data["rows"]:
            w.writerow({k: safe(v) for k, v in r.items()})
        out = stream.getvalue().encode("utf-8-sig")
    elif fmt == "pdf":
        buf = io.BytesIO()
        c = Canvas(buf, pagesize=(612, 792))
        y = 0

        def line(text, size=10, bold=False):
            nonlocal y
            face = "Helvetica-Bold" if bold else "Helvetica"
            for t in simpleSplit(str(text), face, size, 516):
                if y < 48:
                    if y:
                        c.showPage()
                    c.setFillColorRGB(0.23, 0.22, 0.64)
                    c.setFont("Helvetica-Bold", 11)
                    c.drawString(44, 752, "UTIAS   /   " + data["organization"][:50])
                    c.drawRightString(565, 752, "Page " + str(c.getPageNumber()))
                    y = 719
                c.setFillColorRGB(0.09, 0.13, 0.24)
                c.setFont(face, size)
                c.drawString(44, y, t)
                y -= size + 6

        line(data["title"], 19, True)
        line(data["generated"])
        line("  |  ".join(map(str, data["filters"].values())))
        if "Summary" in data["sections"]:
            line(data["summary"], 12, True)
            line(data["recommendation"])
        if "Risk" in data["sections"]:
            for k, n in data["counts"].items():
                line(f"{k}   {n}")
                c.setFillColorRGB(0.38, 0.34, 0.92)
                c.rect(166, y + 15, 370 * n / max(1, len(data["rows"])), 7, fill=1, stroke=0)
        if "Records" in data["sections"]:
            line("Record    /    Severity    /    Status    /    Source or ID", 11, True)
            for r in data["rows"]:
                line(
                    f"{r['name']}   |   {r['severity'] or '—'}   |   {r['status']}   |   {r.get('sources') or r.get('source') or r['id']}",
                    9,
                )
                if len(data["rows"]) == 1 or r["kind"] == "incidents":
                    for k, v in r.items():
                        if v and k != "timeline":
                            line(f"{k}: {v}", 9)
                    for t in r.get("timeline", []):
                        line(t)
        c.save()
        out = buf.getvalue()
    else:
        fail("Use pdf, csv or json")
    return Response(
        out,
        media_type={"csv": "text/csv", "pdf": "application/pdf", "json": "application/json"}[fmt],
        headers={"Content-Disposition": f'attachment; filename="UTIAS-report.{fmt}"'},
    )
