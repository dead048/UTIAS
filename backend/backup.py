"""Portable, authenticated database snapshots. Restore only into an empty database."""

import os, json, gzip, argparse, secrets
from pathlib import Path
from cryptography.fernet import Fernet
from sqlalchemy import select, text, inspect, create_engine
from .db import Base, engine, now, Session, Pulse, Org, log, secret, digest


def directory():
    return Path(os.environ.get("BACKUP_DIR", "backups"))


def codec():
    key = os.environ.get("BACKUP_KEY")
    if not key:
        raise ValueError("Set a separate Fernet BACKUP_KEY")
    return Fernet(key.encode())


def snapshot():
    f = codec()
    directory().mkdir(exist_ok=True, parents=True, mode=0o700)
    stamp = now()
    with engine.connect() as c:
        if engine.dialect.name == "postgresql":
            c = c.execution_options(isolation_level="REPEATABLE READ")
        else:
            c.exec_driver_sql("BEGIN")
        tables = {
            t.name: [dict(x) for x in c.execute(select(t)).mappings()]
            for t in Base.metadata.sorted_tables
            if t.name not in ("heartbeat", "tokens")
        }
        versions = list(
            c.execute(text("SELECT version FROM schema_versions ORDER BY version")).scalars()
        )
    for u in tables["users"]:
        u["version"] += 1
        u["pending"] = None
    for d in tables["deliveries"]:
        if d["status"] in ("Sending", "Queued"):
            d.update(status="Failed", error="Restored. Confirm before retry.")
    for r in tables["records"]:
        if r["kind"] == "jobs" and r["status"] == "Running":
            r["status"] = "Queued"
    data = dict(
        format=1, created=stamp, versions=versions, tables=tables, application=digest(secret)
    )
    blob = f.encrypt(gzip.compress(json.dumps(data).encode(), compresslevel=4))
    name = directory() / f"utias-{stamp}-{secrets.token_hex(4)}.snapshot"
    tmp = name.with_suffix(".pending")
    with os.fdopen(os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as out:
        out.write(blob)
        out.flush()
        os.fsync(out.fileno())
    verify(tmp)
    tmp.replace(name)
    with Session.begin() as s:
        s.merge(Pulse(name="backup", stamp=stamp))
        for o in s.query(Org):
            log(s, o.id, "Scheduler", "Backup verified", "system", name.name)
    keep = max(1, int(os.getenv("BACKUP_KEEP", "14")))
    for old in sorted(
        directory().glob("utias-*.snapshot"), key=lambda x: x.stat().st_mtime, reverse=True
    )[keep:]:
        if old != name:
            old.unlink()
    return name


def verify(path):
    doc = json.loads(gzip.decompress(codec().decrypt(Path(path).read_bytes())))
    if doc.get("format") != 1 or doc["application"] != digest(secret):
        raise ValueError("Use the original APP_SECRET")
    expected = {t.name for t in Base.metadata.sorted_tables} - {"heartbeat", "tokens"}
    if set(doc["tables"]) != expected or doc["versions"] != [1, 2]:
        raise ValueError("Incorrect schema version")
    return doc


def restore(path, target):
    doc = verify(path)
    db = create_engine(target)
    if inspect(db).get_table_names():
        raise ValueError("Restore target must be a new empty database")
    with db.begin() as c:
        Base.metadata.create_all(c)
        if db.dialect.name == "postgresql":
            c.execute(
                text("CREATE INDEX ix_search ON records USING GIN(to_tsvector('simple',name))")
            )
        c.execute(text("CREATE TABLE schema_versions(version INTEGER PRIMARY KEY)"))
        c.execute(text("INSERT INTO schema_versions VALUES(1),(2)"))
        c.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_tenant_sort ON records(org,kind,deleted,created,id)"
            )
        )
        c.execute(
            text("CREATE INDEX IF NOT EXISTS ix_tenant_name ON records(org,kind,lower(name))")
        )
        c.execute(text("CREATE INDEX IF NOT EXISTS ix_audit_time ON audit_logs(org,created)"))
        for t in Base.metadata.sorted_tables:
            data = doc["tables"].get(t.name, [])
            for start in range(0, len(data), 500):
                c.execute(t.insert(), data[start : start + 500])
        if db.dialect.name == "sqlite" and c.exec_driver_sql("PRAGMA foreign_key_check").first():
            raise ValueError("Invalid references")
    db.dispose()


def periodic():
    if not os.getenv("BACKUP_KEY"):
        return
    with Session() as s:
        last = s.get(Pulse, "backup")
        if last and now() - last.stamp < max(1, int(os.getenv("BACKUP_HOURS", "24"))) * 3600:
            return
    snapshot()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["create", "verify", "restore"])
    parser.add_argument("path", nargs="?")
    args = parser.parse_args()
    if args.command == "create":
        print(snapshot())
    elif args.command == "verify":
        print("Verified", verify(args.path)["created"])
    else:
        restore(args.path, os.environ["RESTORE_DATABASE_URL"])
        print("Restored. Verify the isolated instance before switching traffic.")
