import os
import tempfile
import uuid
from pathlib import Path

import pyotp

tmp = tempfile.TemporaryDirectory()
os.environ.update(
    DATABASE_URL="sqlite:///" + str(Path(tmp.name) / "test.db"),
    DEMO="1",
    EMBED_WORKERS="0",
    SEED_COUNT="220",
    SECURE_COOKIES="0",
    REDIS_URL="",
    PREVIEW="0",
)
import pytest
from fastapi.testclient import TestClient

from backend.db import DEFAULTS, Org, Session, add
from backend.intel import normalize
from backend.main import app
from backend.worker import tick


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def post(c, path, **p):
    res = c.post("/api/" + path, json=p)
    assert res.status_code == 200, (path, res.text[:300])
    return res.json()


def login(c, name):
    c.cookies.clear()
    return post(c, "auth/login", email=name + "@utias.local", password="ChangeMe123!")


def get(c, path):
    r = c.get("/api/" + path)
    assert r.status_code == 200, r.text[:300]
    return r.json()


def test_auth(client):
    c = client
    assert c.get("/api/iocs").status_code == 401
    assert (
        c.post(
            "/api/auth/login", json={"email": "admin@utias.local", "password": "bad"}
        ).status_code
        == 401
    )
    login(c, "viewer")
    old = c.cookies["refresh"]
    post(c, "auth/refresh")
    assert c.cookies["refresh"] != old
    assert c.post("/api/iocs", json={"value": "test.example"}).status_code == 403
    assert c.get("/api/users").status_code == 403
    post(c, "auth/logout")
    assert c.get("/api/auth/me").status_code == 401


def test_types():
    for raw, kind in [
        ("::1", "IPv6"),
        ("192.0.2.1", "IPv4"),
        ("a.example.", "Domain"),
        ("https://a.example", "URL"),
        ("a" * 32, "MD5"),
        ("a" * 40, "SHA-1"),
        ("a" * 64, "SHA-256"),
        ("a@b.example", "Email"),
        (":".join(["ac"] * 32), "Certificate"),
        ("as123", "ASN"),
        ("cve-2024-0001", "CVE"),
    ]:
        assert normalize(raw)[1] == kind


def test_flow(client):
    c = client
    login(c, "analyst")
    d = post(c, "iocs", value="Case.Example.", confidence=97)
    i = d["id"]
    url = "iocs/" + i
    assert post(c, "iocs", value="case.example")["id"] == i
    assert c.post("/api/iocs", json={"value": "bad record"}).status_code == 422
    post(c, url + "/enrich")
    post(c, url + "/tags", tags=["case"])
    post(c, url + "/notes", body="Reviewed")
    d = get(c, url)
    assert sum(d["reasons"].values()) == pytest.approx(d["score"], abs=0.51)
    assert "case" in d["tags"] and len(d["timeline"]) > 2
    assert post(c, url + "/verdict", verdict="Malicious")["score"] >= 80
    w = post(c, "watchlists", name="Important", items=[i], threshold=70)
    out = post(
        c,
        "detections",
        events=[dict(asset="Device A", value=d["name"]), dict(value="absent.example")],
    )
    assert out["matches"] == 1 and get(c, "watchlists/" + w["id"])["matches"] == 1
    a = post(c, "alerts", ioc=i, name="Test Alert")
    post(c, "alerts/" + a["id"] + "/assign", owner="Jordan Lee")
    incident = post(c, "alerts/" + a["id"] + "/escalate", name="Example case")
    inc = "incidents/" + incident["id"]
    assert c.patch("/api/" + inc, json=dict(owner="Jordan Lee")).status_code == 200
    post(c, inc + "/timeline", body="Opened case")
    post(c, inc + "/evidence", body="Internal reference")
    assert get(c, inc)["owner"] == "Jordan Lee"
    report = post(c, "reports", name="Case report", type="Incident report", target=incident["id"])
    r = "reports/" + report["id"]
    assert get(c, r)["preview"]["rows"][0]["id"] == incident["id"]
    assert c.get("/api/" + r + "/download").content.startswith(b"%PDF")
    assert b"Example case" in c.get("/api/" + r + "/download?format=csv").content
    assert get(c, r + "/download?format=json")["rows"][0]["timeline"]
    post(c, inc + "/close")
    assert get(c, inc)["status"] == "Closed"
    assert post(c, "iocs/bulk-import", items=["a.example", "A.EXAMPLE", "bad value"])["failed"] == 1
    assert post(c, url + "/verdict", verdict="Benign")["score"] == 0
    login(c, "admin")
    assert c.request("DELETE", "/api/" + url, json={}).status_code == 200
    assert c.get("/api/" + url).status_code == 404
    assert get(c, "audit-logs?q=delete")["total"] >= 1


def test_jobs(client):
    c = client
    login(c, "admin")
    src = post(c, "data-sources", name="Feed", type="Demo", poll=15)
    url = "data-sources/" + src["id"]
    assert "Demo" in post(c, url + "/test")["test"]
    job = post(c, url + "/sync")
    tick(True)
    tick(False)
    d = get(c, "jobs/" + job["id"])
    assert d["status"] == "Completed" and d["added"] == 20
    assert get(c, "system/health")["Worker"] == "Online"
    for section in ("summary", "timeseries", "source-health", "top-threats"):
        assert get(c, "dashboard/" + section)


def test_admin(client):
    c = client
    login(c, "admin")
    r = post(c, "roles", name="Training", permissions=["read"])
    name = "temp@utias.local"
    pwd = "SecureTestPass-123"
    post(c, "users", role=r["id"], email=name, name="Test User", password=pwd)
    assert post(c, "auth/login", email=name, password=pwd)["must"]
    post(c, "auth/password", current=pwd, password=pwd + "a")
    key = post(c, "auth/totp", password=pwd + "a")["key"]
    post(c, "auth/totp", password=pwd + "a", code=pyotp.TOTP(key).now())
    post(c, "auth/logout")
    challenge = post(c, "auth/login", email=name, password=pwd + "a")["challenge"]
    assert post(c, "auth/verify-2fa", challenge=challenge, code=pyotp.TOTP(key).now())["totp"]


def test_tenant(client):
    c = client
    login(c, "admin")
    with Session.begin() as s:
        org = Org(name="Other", config=DEFAULTS, id=str(uuid.uuid4()))
        s.add(org)
        s.flush()
        item = add(s, org.id, "iocs", "private.example")
    assert c.get("/api/iocs/" + item.id).status_code == 404
    assert get(c, "iocs?q=private.example")["total"] == 0


def test_catalog_and_assignment(client):
    c = client
    login(c, "admin")
    entry = post(c, "iocs", value="assigned.example")
    mine = post(c, "alerts", ioc=entry["id"], name="Assigned", owner="Maya Chen")
    other = post(c, "alerts", ioc=entry["id"], name="Other", owner="Jordan Lee")
    count = get(c, "iocs?limit=1")["total"]
    for days in (1, 7, 30):
        d = get(c, "overview?days=" + str(days))
        assert d["metrics"][0]["total"] == count
        assert sum(pair[1] for pair in d["types"]) == count
        assert sum(r["Total"] for r in d["series"]) == d["metrics"][0]["recent"]
    login(c, "responder")
    assert get(c, "alerts/" + mine["id"])["name"] == "Assigned"
    assert c.get("/api/alerts/" + other["id"]).status_code == 404
    assert all(r["owner"] == "Maya Chen" for r in get(c, "alerts")["items"])
    assert c.get("/api/operations/connections").status_code == 403
    assert c.post("/api/reports", json={"type": "Threat landscape"}).status_code == 422
    assert get(c, "iocs?q=assigned.example&exact=1")["items"][0]["alerts"] == 1


def test_collector(client):
    from backend.db import Batch

    c = client
    login(c, "admin")
    item = post(c, "iocs", value="collector.example")
    post(c, "iocs", value="secondary.example")
    token = post(c, "operations/collector", name="test collector")["token"]
    headers = {"Authorization": "Bearer " + token}
    assert c.get("/api/iocs", headers=headers).status_code in (401, 403)
    body = {
        "source": "test",
        "batch_id": "idempotent",
        "events": [
            {
                "asset": "laptop-7",
                "url": "https://collector.example/path",
                "domain": "secondary.example",
            }
        ],
    }

    def send():
        return c.post("/api/telemetry/batches", headers=headers, json=body)

    first = send()
    assert first.status_code == 202
    job = first.json()["id"]
    assert send().json()["id"] == job
    with Session() as s:
        assert "collector.example" not in s.query(Batch).filter_by(job=job).one().payload
    for _ in range(6):
        tick(True)
        result = c.get("/api/telemetry/batches/" + job, headers=headers).json()
        if result["status"] == "Completed":
            break
    assert result["matches"] == 2
    assert send().json()["status"] == "Completed"
    with Session() as s:
        assert s.query(Batch).filter_by(job=job).one().payload is None
    assert "Same asset within 24h" in str(get(c, "iocs/" + item["id"] + "/relationships"))
    post(c, "operations/collector", revoke=get(c, "operations/connections")["collectors"][0]["id"])
    assert send().status_code == 401


def test_delivery_retry(client, monkeypatch):
    from backend import db, delivery

    login(client, "admin")
    monkeypatch.setattr(delivery, "demo", False)
    monkeypatch.setattr(db, "demo", False)
    monkeypatch.setenv("UTIAS_WEBHOOK_URL", "https://example.invalid/hook")
    calls = []

    def simulated(destination, **kwargs):
        calls.append(kwargs["json"])
        if len(calls) == 1:
            raise TimeoutError()
        return type("Response", (), {"raise_for_status": lambda: None})

    monkeypatch.setattr(delivery.httpx, "post", simulated)
    with Session.begin() as s:
        o = s.query(Org).filter(Org.name != "Other").first()
        o.config["channels"] = ["Webhook"]
        o.config["notifications"] = True
        r = add(s, o.id, "incidents", "Private incident")
        db.notify(s, o.id, "Internal", r)
    delivery.deliver()
    with Session.begin() as s:
        d = s.query(db.Delivery).one()
        assert d.status == "Queued" and d.attempts == 1 and d.due > db.now()
        d.due = 0
    delivery.deliver()
    with Session.begin() as s:
        assert s.query(db.Delivery).one().status == "Sent"
        assert calls[0] == calls[1] and "Private incident" not in str(calls)
        s.get(Org, o.id).config["channels"] = []


def test_backup(client, monkeypatch, tmp_path):
    from cryptography.fernet import Fernet
    from backend.backup import snapshot, verify, restore
    from sqlalchemy import create_engine, text

    monkeypatch.setenv("BACKUP_DIR", str(tmp_path))
    monkeypatch.setenv("BACKUP_KEY", Fernet.generate_key().decode())
    path = snapshot()
    doc = verify(path)
    assert "tokens" not in doc["tables"]
    target = "sqlite:///" + str(tmp_path / "restored.db")
    restore(path, target)
    with create_engine(target).connect() as c:
        assert c.scalar(text("SELECT COUNT(*) FROM records")) == len(doc["tables"]["records"])
        assert c.scalar(text("SELECT COUNT(*) FROM tokens")) == 0
    with pytest.raises(ValueError):
        restore(path, target)


def test_vendor_contracts(monkeypatch):
    from backend import providers
    import json

    responses = {
        "VirusTotal": {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 6, "harmless": 1}}}
        },
        "AbuseIPDB": {"data": {"abuseConfidenceScore": 90}},
        "URLhaus": {"query_status": "ok", "threat": "test"},
        "MalwareBazaar": {"query_status": "ok", "data": [{"signature": "test"}]},
    }
    for name, response in responses.items():
        monkeypatch.setenv(providers.VENDORS[name], "fixture")
        monkeypatch.setattr(providers, "read", lambda *a, **kw: json.dumps(response))
        assert providers.vendor(name, "192.0.2.1", "IPv4")["reputation"] == "Malicious"


def test_full_catalog_and_enrichment_job(client, monkeypatch):
    c = client
    login(c, "admin")
    r = post(c, "iocs", value="remote-filter.example", tags=["testing-facets"])
    facets = get(c, "lookups/filters/iocs")
    assert "testing-facets" in facets["tags"]
    assert get(c, "lookups/records?root=" + r["id"])[0]["name"] == r["name"]
    assert get(c, "iocs?tags=testing-facets")["total"] == 1
    post(c, "iocs/bulk-update", ids=[r["id"]], action="queue-enrichment")
    for _ in range(5):
        tick(True)
        if get(c, "jobs?task=Enrichment")["items"][0]["status"] == "Completed":
            break
    assert get(c, "iocs/" + r["id"])["enriched"]
    monkeypatch.setenv("PUBLIC_ORIGIN", "https://utias.example")
    response = c.post(
        "/api/iocs",
        json={"value": "outside.example"},
        headers={"Origin": "https://unrelated.example"},
    )
    assert response.status_code == 403
    assert "frame-ancestors 'none'" in c.get("/api/workspace").headers["Content-Security-Policy"]


def test_collector_file_checkpoint(tmp_path, monkeypatch):
    from scripts import collector
    import json

    path = tmp_path / "in.ndjson"
    point = tmp_path / "checkpoint.json"
    path.write_text('{"domain":"device.example","private_note":"exclude"}\n{"ip":')
    captured = []

    def post_batch(url, **params):
        captured.append(params["json"])

        class Result:
            def raise_for_status(self):
                return None

            def json(self):
                return {"id": "accepted"}

        return Result()

    monkeypatch.setattr(collector.httpx, "post", post_batch)

    def send():
        return collector.forward(path, point, "office", "https://test.invalid", "fixture")

    assert send() and not send()
    assert "private_note" not in str(captured[0])
    with path.open("a") as out:
        out.write('"192.0.2.42"}\n')
    assert send() and not send()
    assert len(captured) == 2 and captured[1]["events"] == [{"ip": "192.0.2.42"}]
    assert json.loads(point.read_text())["offset"] == path.stat().st_size


def test_channels(monkeypatch):
    from backend import delivery

    monkeypatch.setattr(delivery, "demo", False)
    events = []

    def receive(url, **kw):
        events.append(kw["json"])
        return type("Response", (), {"raise_for_status": lambda: None})

    monkeypatch.setattr(delivery.httpx, "post", receive)
    monkeypatch.setattr(delivery, "mail", lambda *args: events.append(args) or True)
    for key in ["MAIL_FROM", "SMTP_HOST", "ALERT_EMAIL"]:
        monkeypatch.setenv(key, "alerts@example.org")
    for channel in ["Teams", "Slack", "Email"]:
        if channel != "Email":
            monkeypatch.setenv(delivery.CHANNELS[channel], "https://example.invalid/test")
        delivery.send(
            channel, dict(id="abc", resource="alerts", severity="High", record="record-id")
        )
    assert events[0]["attachments"][0]["content"]["type"] == "AdaptiveCard"
    assert "record-id" in events[1]["text"] and "record-id" in events[2][2]


def test_live_setup(tmp_path, monkeypatch):
    import secrets
    from scripts.configure import setup
    from scripts.preflight import validate
    from dotenv import dotenv_values

    example = Path(".env.example").read_text()
    monkeypatch.chdir(tmp_path)
    Path(".env.example").write_text(example)
    answers = iter(["https://utias.example", "operator@example.org"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    secret = secrets.token_hex(20)
    monkeypatch.setattr("getpass.getpass", lambda _: secret)
    setup(True)
    config = dotenv_values(".env")
    assert not validate(config)
    assert validate(dict(config, SECURE_COOKIES="0"))
    assert validate(dict(config, DEMO="1"))
    assert Path(".env").stat().st_mode & 0o777 == 0o600
    setup(False)
    assert dotenv_values(".env") == config
