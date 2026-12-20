import base64
import hashlib
import os
import secrets
import time
import uuid

from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from dotenv import load_dotenv
from fastapi import HTTPException
from sqlalchemy import (
    JSON,
    Column,
    ForeignKey,
    Index,
    Integer,
    String,
    UniqueConstraint,
    create_engine,
    event,
    text,
)
from sqlalchemy.ext.mutable import MutableDict
from sqlalchemy.orm import declarative_base, sessionmaker

load_dotenv()
demo = os.getenv("DEMO", "1") == "1"
secret = os.getenv("APP_SECRET", "")
if len(secret) < 32:
    if not demo:
        raise RuntimeError("Configure APP_SECRET with at least 32 random characters")
    secret = secrets.token_urlsafe(48)
cipher = Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest()))
hasher = PasswordHasher()
engine = create_engine(os.getenv("DATABASE_URL", "sqlite:///utias.db"), pool_pre_ping=True)
if engine.dialect.name == "sqlite":

    @event.listens_for(engine, "connect")
    def configure(conn, _):
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=20000")


Session = sessionmaker(engine, expire_on_commit=False)
Base = declarative_base()


def uid():
    return str(uuid.uuid4())


def now():
    return int(time.time())


def fail(msg, status=422):
    raise HTTPException(status, msg)


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


class Row:
    id = Column(String(36), primary_key=True, default=uid)
    created = Column(Integer, default=now, nullable=False)
    updated = Column(Integer, default=now, onupdate=now, nullable=False)


class Org(Row, Base):
    __tablename__ = "organizations"
    name = Column(String, unique=True)
    config = Column(MutableDict.as_mutable(JSON), default=dict)


class Scoped(Row):
    org = Column(String(36), ForeignKey("organizations.id"), nullable=False, index=True)


class Role(Scoped, Base):
    __tablename__ = "roles"
    name = Column(String, nullable=False)
    permissions = Column(JSON)
    builtin = Column(Integer, default=0)
    __table_args__ = (UniqueConstraint("org", "name"),)


class User(Scoped, Base):
    __tablename__ = "users"
    email = Column(String, unique=True, nullable=False)
    name = Column(String)
    role = Column(String(36), ForeignKey("roles.id"), nullable=False)
    password = Column(String)
    active = Column(Integer, default=1)
    fails = Column(Integer, default=0)
    locked = Column(Integer, default=0)
    last = Column(Integer)
    totp = Column(String)
    pending = Column(String)
    must = Column(Integer, default=0)
    version = Column(Integer, default=0)


class Token(Scoped, Base):
    __tablename__ = "tokens"
    user = Column(String(36), ForeignKey("users.id"), index=True)
    kind = Column(String)
    name = Column(String)
    hash = Column(String, unique=True)
    expires = Column(Integer)


class Record(Scoped, Base):
    __tablename__ = "records"
    kind = Column(String, nullable=False)
    name = Column(String, nullable=False)
    unique_key = Column(String)
    status = Column(String)
    severity = Column(String)
    data = Column(MutableDict.as_mutable(JSON), default=dict)
    deleted = Column(Integer, default=0)
    __table_args__ = (
        UniqueConstraint("org", "kind", "unique_key"),
        Index("ix_listing", "org", "kind", "deleted", "created"),
        Index("ix_status", "org", "kind", "status"),
        Index("ix_lookup", "org", "name"),
    )


class Edge(Scoped, Base):
    __tablename__ = "relationships"
    a = Column(String(36), ForeignKey("records.id"), index=True)
    b = Column(String(36), ForeignKey("records.id"), index=True)
    reason = Column(String)
    confidence = Column(Integer)
    __table_args__ = (UniqueConstraint("a", "b", "reason"),)


class Event(Scoped, Base):
    __tablename__ = "timeline"
    record = Column(String(36), ForeignKey("records.id"), index=True)
    actor = Column(String)
    title = Column(String)
    body = Column(String)


class Audit(Scoped, Base):
    __tablename__ = "audit_logs"
    actor = Column(String)
    action = Column(String)
    resource = Column(String)
    target = Column(String)
    result = Column(String)
    ip = Column(String)
    agent = Column(String)
    request_id = Column(String)


class Snapshot(Scoped, Base):
    __tablename__ = "report_snapshots"
    report = Column(String(36), ForeignKey("records.id"), unique=True)
    content = Column(JSON)


class Pulse(Base):
    __tablename__ = "heartbeat"
    name = Column(String, primary_key=True)
    stamp = Column(Integer)


class Observation(Scoped, Base):
    __tablename__ = "observations"
    indicator = Column(String(36), ForeignKey("records.id"), nullable=False, index=True)
    source = Column(String, nullable=False)
    details = Column(JSON, nullable=False)
    __table_args__ = (Index("ix_observations", "org", "indicator", "created"),)


class Batch(Scoped, Base):
    __tablename__ = "event_batches"
    key = Column(String, nullable=False)
    job = Column(String(36), ForeignKey("records.id"), nullable=False, unique=True)
    payload = Column(String)
    __table_args__ = (UniqueConstraint("org", "key"),)


class Delivery(Scoped, Base):
    __tablename__ = "deliveries"
    channel = Column(String)
    event_id = Column(String(36), ForeignKey("records.id"), nullable=False)
    status = Column(String, default="Queued")
    due = Column(Integer, default=now)
    attempts = Column(Integer, default=0)
    error = Column(String, default="")
    __table_args__ = (Index("ix_outbox", "status", "due"), UniqueConstraint("channel", "event_id"))


class Receipt(Scoped, Base):
    __tablename__ = "receipts"
    user = Column(String(36), ForeignKey("users.id"))
    notice = Column(String(36), ForeignKey("records.id"))
    __table_args__ = (UniqueConstraint("user", "notice"),)


def migrate():
    with engine.begin() as c:
        if engine.dialect.name == "postgresql":
            c.execute(text("SELECT pg_advisory_xact_lock(982311)"))
        c.execute(text("CREATE TABLE IF NOT EXISTS schema_versions(version INTEGER PRIMARY KEY)"))
        if not c.scalar(text("SELECT count(*) FROM schema_versions WHERE version=1")):
            Base.metadata.create_all(c)
            if engine.dialect.name == "postgresql":
                c.execute(
                    text("CREATE INDEX ix_search ON records USING GIN(to_tsvector('simple',name))")
                )
            c.execute(text("INSERT INTO schema_versions VALUES (1)"))
        if not c.scalar(text("SELECT count(*) FROM schema_versions WHERE version=2")):
            Base.metadata.create_all(c)
            c.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_tenant_sort ON records(org,kind,deleted,created,id)"
                )
            )
            c.execute(
                text("CREATE INDEX IF NOT EXISTS ix_tenant_name ON records(org,kind,lower(name))")
            )
            c.execute(text("CREATE INDEX IF NOT EXISTS ix_audit_time ON audit_logs(org,created)"))
            c.execute(text("INSERT INTO schema_versions VALUES (2)"))


def rows(s, o, k=None):
    q = s.query(Record).filter_by(org=o, deleted=0)
    return q.filter_by(kind=k) if k else q


def get(s, o, k, i):
    return rows(s, o, k).filter_by(id=i).first() or fail("Record unavailable", 404)


def add(s, o, k, name, status="Active", severity=None, created=None, key=None, **data):
    r = Record(
        org=o,
        id=uid(),
        kind=k,
        name=name,
        status=status,
        severity=severity,
        data=data,
        unique_key=key,
        created=created or now(),
        updated=created or now(),
    )
    s.add(r)
    return r


def link(s, r, b, reason="Related", confidence=100):
    if r.id == b.id or r.org != b.org:
        fail("Invalid relationship")
    a, z = sorted([r.id, b.id])
    if not s.query(Edge).filter_by(a=a, b=z, reason=reason).first():
        s.add(Edge(org=r.org, a=a, b=z, reason=reason, confidence=confidence))


def timeline(s, r, title, body="", actor="System", stamp=None):
    s.add(
        Event(org=r.org, record=r.id, actor=actor, title=title, body=body, created=stamp or now())
    )
    r.updated = now()


def public(r):
    return dict(
        r.data,
        id=r.id,
        name=r.name,
        kind=r.kind,
        status=r.status,
        severity=r.severity,
        created=r.created,
        updated=r.updated,
    )


def notify(s, o, name, r=None, user=None):
    n = add(
        s,
        o,
        "notifications",
        name,
        "Unread",
        target=r.id if r else "",
        user=user,
        resource=r.kind if r else "",
    )
    if (
        not demo
        and r
        and not user
        and r.kind in ("alerts", "incidents", "jobs", "watchlists", "iocs", "reports")
    ):
        config = s.get(Org, o).config
        for channel in config.get("channels", []) if config.get("notifications") else []:
            s.flush()
            s.add(Delivery(org=o, channel=channel, event_id=n.id))
    return n


def log(s, o, actor, action, kind="", target="", req=None, result="Success"):
    s.add(
        Audit(
            org=o,
            actor=actor,
            action=action,
            resource=kind,
            target=target,
            result=result,
            ip=req.client.host if req and req.client else "local",
            agent=req.headers.get("user-agent", "")[:240] if req else "UTIAS",
            request_id=getattr(req.state, "rid", "") if req else "",
        )
    )


PERMISSIONS = [
    "read",
    "alerts",
    "incidents",
    "intel",
    "watch",
    "detect",
    "reports",
    "sources",
    "admin",
    "audit",
    "health",
    "delete",
]
ROLES = {
    "Super Administrator": PERMISSIONS,
    "Security Analyst": ["read", "alerts", "incidents", "intel", "watch", "reports", "detect"],
    "Incident Responder": ["read", "incidents", "alerts", "reports"],
    "Threat Hunter": ["read", "watch", "intel", "detect", "reports"],
    "Read-Only Viewer": ["read"],
}
WEIGHTS = {
    "Reliability": 10,
    "Independent sources": 8,
    "Freshness": 6,
    "Recent activity": 6,
    "Reputation": 24,
    "Malware": 6,
    "Actor": 4,
    "Campaign": 4,
    "Detection": 8,
    "Confidence": 12,
    "Verdict": 8,
    "Feed severity": 4,
}
DEFAULTS = dict(
    timezone="UTC",
    dateFormat="MMM DD",
    threshold=60,
    poll=60,
    retention=365,
    retries=2,
    maxUpload=4,
    rate=600,
    attempts=5,
    defaultSeverity="Medium",
    notifications=True,
    weights=WEIGHTS,
    reportTitle="Security operations",
    logo="",
)
if __name__ == "__main__":
    migrate()
