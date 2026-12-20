from .stream import process
from .delivery import deliver
from .backup import periodic
from sqlalchemy import func
import json
import sys
import threading
import time

from .auth import mail
from .db import (
    Org,
    Pulse,
    Record,
    Session,
    Snapshot,
    Token,
    add,
    demo,
    fail,
    get,
    log,
    notify,
    now,
    rows,
)
from .intel import import_batch, provider, enrich
from .reports import download, generate


def queue(s, o, src):
    if src.status != "Enabled":
        fail("Enable this source first")
    return add(
        s, o, "jobs", src.name, "Queued", task="Ingestion", source=src.id, progress=0, attempt=0
    )


def tick(worker):
    with Session.begin() as s:
        name = "worker" if worker else "scheduler"
        pulse = s.get(Pulse, name)
        if not pulse or now() - pulse.stamp > 10:
            s.merge(Pulse(name=name, stamp=now()))
        if not worker:
            for src in s.query(Record).filter_by(kind="data-sources", status="Enabled", deleted=0):
                if (
                    now() - max(src.data.get("run", 0), src.data.get("success", src.created))
                    >= src.data["poll"] * 60
                ):
                    src.data["run"] = now()
                    queue(s, src.org, src)
            for z in s.query(Record).filter_by(kind="schedules", status="Active", deleted=0):
                if now() >= z.data["next"]:
                    z.data["next"] = now() + z.data["days"] * 86400
                    add(
                        s,
                        z.org,
                        "jobs",
                        z.name,
                        "Queued",
                        task="Report",
                        spec=z.data["spec"],
                        progress=0,
                        attempt=0,
                    )
            for org in s.query(Org):
                if now() - org.config.get("cleanup", 0) > 86400:
                    org.config["cleanup"] = now()
                    s.query(Token).filter(Token.expires < now(), Token.org == org.id).delete()
                    for x in rows(s, org.id, "iocs").filter(
                        Record.updated < now() - org.config["retention"] * 86400,
                        Record.status == "Archived",
                    ):
                        x.deleted = 1
                        x.unique_key = None
            return
        q = s.query(Record).filter_by(kind="jobs", deleted=0)
        for j in q.filter(Record.status == "Running", Record.updated < now() - 900):
            j.status = "Queued"
        j = (
            q.filter(
                Record.status == "Queued",
                func.coalesce(Record.data["retry"].as_integer(), 0) <= now(),
            )
            .order_by(Record.created)
            .with_for_update(skip_locked=True)
            .first()
        )
        if not j or j.data.get("retry", 0) > now():
            return
        j.status = "Running"
        j.data.update(attempt=j.data["attempt"] + 1, progress=20, start=now())
        jid = j.id
        o = j.org
    try:
        with Session.begin() as s:
            job = get(s, o, "jobs", jid)
            if job.data["task"] == "Telemetry":
                process(s, job)
            elif job.data["task"] == "Enrichment":
                item = get(s, o, "iocs", job.data["indicator"])
                enrich(s, item, "Worker")
                job.data.update(fetched=1, changed=1, failed=0)
            elif job.data["task"] == "Report":
                p = job.data["spec"]
                r = generate(s, o, p, "Scheduler")
                job.data["report"] = r.id
                if p.get("email") and not demo:
                    if not mail(
                        p["email"],
                        r.name,
                        "Scheduled UTIAS report",
                        download(
                            s.query(Snapshot).filter_by(report=r.id).one().content, "pdf"
                        ).body,
                    ):
                        fail("Configure SMTP before scheduling email")
            else:
                src = get(s, o, "data-sources", job.data["source"])
                if src.status != "Enabled":
                    fail("Source disabled")
                items = provider(src).fetch()
                if not items and src.data.get("endpoint") != "FEODO":
                    fail("Empty feed")
                result = dict(fetched=0, added=0, changed=0, failed=0, skipped=0, errors=[])
                for i in range(0, len(items), 2000):
                    partial = import_batch(s, o, items[i : i + 2000], src.name, "Ingestion")
                    for key in result:
                        result[key] += partial[key]
                if items and result["failed"] == len(items):
                    fail("Invalid feed")
                job.data.update(result)
                src.data.update(
                    success=now(),
                    total=src.data.get("total", 0) + result["added"] + result["changed"],
                    error="",
                    health="Healthy" if src.data.get("endpoint") else "Demo Mode",
                )
            job.status = "Completed"
            job.data.update(progress=100, end=now(), error="")
            log(s, o, "Worker", "Completed", "jobs", jid)
    except Exception as e:
        with Session.begin() as s:
            job = get(s, o, "jobs", jid)
            dead = job.data["attempt"] > s.get(Org, o).config["retries"]
            job.status = "Failed" if dead else "Queued"
            job.data.update(
                error="Processing failed · " + type(e).__name__,
                retry=now() + 5 * job.data["attempt"],
                end=now(),
                deadLetter=dead,
            )
            src = rows(s, o, "data-sources").filter_by(id=job.data.get("source")).first()
            if src:
                if src.data.get("health") != "Error":
                    notify(s, o, "Feed unavailable · " + src.name, src)
                src.data.update(failure=now(), health="Error", error=job.data["error"])
            if dead:
                notify(s, o, "Job failed · " + job.name, job)
            log(s, o, "Worker", "Job attempt", "jobs", jid, result="Failed")


def run(worker=True):
    while True:
        try:
            tick(worker)
            if worker:
                deliver()
            else:
                periodic()
        except Exception as e:
            print(json.dumps({"service": "worker", "error": type(e).__name__}), flush=True)
        time.sleep(1 if worker else 15)


def threads():
    for k in [True, False]:
        threading.Thread(target=run, args=(k,), daemon=True).start()


if __name__ == "__main__":
    run(sys.argv[-1] != "scheduler")
