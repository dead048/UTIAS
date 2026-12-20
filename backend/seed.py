import math
import os
import random

from sqlalchemy import text

from .db import (
    DEFAULTS,
    ROLES,
    WEIGHTS,
    Org,
    Role,
    Session,
    User,
    add,
    demo,
    digest,
    engine,
    hasher,
    link,
    log,
    migrate,
    notify,
    now,
    timeline,
    uid,
)
from .intel import COUNTRIES, LEVELS, check_watch, normalize, score
from .reports import generate, stamp


def seed():
    migrate()
    with Session.begin() as s:
        if engine.dialect.name == "postgresql":
            s.execute(text("SELECT pg_advisory_xact_lock(982312)"))
        if s.query(Org).first():
            org = s.query(Org).first()
            original = org.config.get("demoMode")
            if original is None:
                original = bool(s.query(User).filter_by(email="admin@utias.local").first())
            if demo != original:
                raise RuntimeError("Use separate databases for demo and live installations")
            org.config["demoMode"] = original
            return
        o = uid()
        s.add(Org(id=o, name="Nexus Security", config={**DEFAULTS, "demoMode": demo}))
        s.flush()
        users = []
        for i, (role, perms) in enumerate(ROLES.items()):
            rid = uid()
            s.add(Role(id=rid, org=o, name=role, permissions=perms, builtin=1))
            s.flush()
            if i and not demo:
                continue
            email = (
                ["admin", "analyst", "responder", "hunter", "viewer"][i] + "@utias.local"
                if demo
                else os.environ["ADMIN_EMAIL"].lower()
            )
            password = "ChangeMe123!" if demo else os.environ["ADMIN_PASSWORD"]
            if len(password) < 12:
                raise ValueError("Use at least 12 characters")
            u = User(
                org=o,
                id=uid(),
                email=email,
                name=["Alex Morgan", "Jordan Lee", "Maya Chen", "Sam Rivera", "Taylor Kim"][i],
                role=rid,
                password=hasher.hash(password),
                must=int(not demo),
            )
            s.add(u)
            users.append(u)
        if not demo:
            return
        rng = random.Random(82)
        pick = rng.choice
        ts = now()
        people = [u.name for u in users[:4]]
        sources = []
        actors = []
        malware = []
        campaigns = []
        for i, name in enumerate(
            [
                "AbuseIPDB",
                "AlienVault OTX",
                "URLhaus",
                "MalwareBazaar",
                "MISP Community",
                "OpenCTI",
                "ThreatFox",
                "STIX Exchange",
            ]
        ):
            st = ts - 120 - i * 190
            src = add(
                s,
                o,
                "data-sources",
                name,
                "Enabled",
                type=[
                    "JSON",
                    "JSON",
                    "URLhaus",
                    "MalwareBazaar",
                    "MISP",
                    "OpenCTI",
                    "Abuse.ch",
                    "STIX/TAXII",
                ][i],
                poll=1440,
                success=st,
                total=0,
                endpoint="",
                health="Demo Mode",
                error="",
                reliability=90,
            )
            sources.append(src)
            a = add(
                s,
                o,
                "actors",
                [
                    "APT28",
                    "Lazarus Group",
                    "Sandworm",
                    "FIN7",
                    "APT41",
                    "Kimsuky",
                    "Scattered Spider",
                    "Turla",
                ][i],
                description="Simulated intelligence profile for analyst training.",
                region=pick(COUNTRIES),
                motivation=pick(["Espionage", "Financial"]),
                sectors="Finance, Technology",
                confidence=93,
                tags=["tracked"],
            )
            m = add(
                s,
                o,
                "malware",
                [
                    "Emotet",
                    "WannaCry",
                    "Industroyer",
                    "Carbanak",
                    "Cobalt Strike",
                    "Agent Tesla",
                    "RedLine",
                    "Snake",
                ][i],
                category=pick(["Loader", "Trojan", "Ransomware"]),
                platforms="Windows",
                description="Demo family association. Validate independently.",
            )
            c = add(
                s,
                o,
                "campaigns",
                [
                    "Midnight Echo",
                    "Blue Horizon",
                    "Winter Storm",
                    "Silent Tide",
                    "Shadow Relay",
                    "Amber Dawn",
                    "Northern Cloud",
                    "Dark Orbit",
                ][i],
                description="Synthetic campaign tracked across demo feeds.",
                sectors="Technology",
                confidence=88,
                start=stamp(ts - 864000)[:10],
            )
            actors.append(a)
            malware.append(m)
            campaigns.append(c)
            link(s, a, m, "Malware")
            link(s, a, c, "Campaign")
            link(s, c, m, "Malware")
        iocs = []
        by_source = {r.name: 0 for r in sources}
        for i in range(int(os.getenv("SEED_COUNT", "2846"))):
            n = i % 8
            v, t = normalize(
                [
                    f"{['192.0.2', '198.51.100', '203.0.113'][i % 3]}.{i // 3 + 1}"
                    if i < 750
                    else f"2001:db8::{i:x}",
                    f"cdn-{i}.example",
                    f"https://files-{i}.example/index",
                    digest(str(i)),
                    f"events{i}@mail.example",
                ][rng.choices(range(5), [42, 25, 15, 13, 5])[0]]
            )
            if i < 8:
                v, t = normalize(
                    [
                        "192.0.2.42",
                        "update-sync.example",
                        "https://secure-login.example/verify",
                        digest("emotet"),
                        "198.51.100.23",
                        "cdn-storage.example",
                        "203.0.113.75",
                        "alerts@verify.example",
                    ][i]
                )
            if i in [123, 67, 224] and t == "IPv4":
                continue
            if i < 80:
                age = i * i * 67 + 4800
            else:
                bucket = rng.choices(
                    range(72),
                    [
                        max(
                            8,
                            24
                            + 9 * math.sin(x * 0.6)
                            + 7 * math.sin(x * 1.57)
                            + 6 * math.cos(x * 2.8)
                            - x * 0.12,
                        )
                        for x in range(72)
                    ],
                )[0]
                age = (
                    (bucket * 10500 + rng.randrange(10500))
                    if rng.random() < 0.43
                    else rng.randint(760000, 2592000)
                )
            first = ts - age
            last = ts - int(age * rng.random())
            src = [z.name for z in rng.sample(sources, 3 if i < 20 else rng.choice([1, 1, 2, 3]))]
            for z in src:
                by_source[z] += 1
            country = rng.choices(
                COUNTRIES, [24, 15, 13, 9, 7, 6, 5, 4, 3, 3, 3, 2, 2, 2, 2, 1, 1, 1]
            )[0]
            d = dict(
                type=t,
                confidence=rng.randint(76, 100),
                reputation="Malicious"
                if i < 20
                else pick(["Malicious", "Suspicious", "Unknown", "Malicious", "Benign"]),
                verdict="Unknown",
                sources=src,
                tags=[pick(["phishing", "botnet", "ransomware", "c2", "trojan"])],
                first=first,
                last=last,
                feedSeverity="Critical" if i < 20 else pick(LEVELS),
                matches=int(i < 80),
                actor=actors[n].name,
                malware=malware[n].name,
                campaign=campaigns[n].name,
                country=country,
                reliability=90,
            )
            d["score"] = score(d, WEIGHTS)[0]
            r = add(
                s,
                o,
                "iocs",
                v,
                "Active",
                LEVELS[min(4, d["score"] // 20)],
                first,
                digest(t + v),
                **d,
            )
            iocs.append(r)
            if i < 32:
                s.flush()
                for target in (actors[n], malware[n], campaigns[n]):
                    link(s, r, target, target.kind.title(), 90)
        s.flush()
        for i, r in enumerate(sources):
            count = by_source[r.name]
            r.data["total"] = count
            add(
                s,
                o,
                "jobs",
                r.name,
                "Completed",
                created=r.data["success"] - 14,
                source=r.id,
                task="Ingestion",
                progress=100,
                fetched=count,
                added=count,
                changed=0,
                failed=0,
                skipped=0,
                end=r.data["success"],
                attempt=1,
            )
        names = [
            "Malicious IP detected",
            "Suspicious domain activity",
            "Phishing URL detected",
            "Malware hash match",
            "Command and control traffic",
            "Watchlist domain match",
            "Unusual outbound connection",
            "Suspicious email sender",
        ]
        for i, r in enumerate(iocs[:80]):
            st = ts - 118 - i * i * 67
            severity = ["Critical", "High", "Critical", "Medium", "High", "Low", "High", "Medium"][
                i % 8
            ]
            status = (
                "New"
                if i < 4
                else ("In Review" if i < 40 else ("Escalated" if i < 48 else "Resolved"))
            )
            asset = ["WS-FIN-04", "DC-PROD-02", "GW-EDGE-01", "LT-HR-08", "SRV-APP-12"][i % 5]
            a = add(
                s,
                o,
                "alerts",
                names[i % 8],
                status,
                severity,
                st,
                ioc=r.id,
                indicator=r.name,
                type=r.data["type"],
                confidence=r.data["confidence"],
                source=r.data["sources"][0],
                rule="Exact match",
                asset=asset,
                owner=pick(people) if i > 3 else "",
                description=f"Demo telemetry for {asset} matched a tracked indicator.",
            )
            d = add(
                s,
                o,
                "detections",
                r.name,
                "Matched",
                severity,
                st,
                ioc=r.id,
                asset=asset,
                source=pick(["DNS", "Firewall", "Proxy"]),
                rule="Exact match",
                score=r.data["score"],
                confidence=r.data["confidence"],
                alert=a.id,
                event="Connection",
                timestamp=stamp(st),
            )
            link(s, r, a, "Alert")
            link(s, d, r, "Detection")
            link(s, d, a, "Alert")
            if i < 4:
                notify(s, o, a.name, a)
            if 40 <= i < 48:
                inc = add(
                    s,
                    o,
                    "incidents",
                    names[i % 8] + " · " + asset,
                    pick(["Open", "Investigating", "Contained"]),
                    severity,
                    st,
                    owner=pick(people),
                    assets=asset,
                    priority="P2",
                    team="Security Operations",
                    description=a.data["description"],
                    source=a.data["source"],
                    type="Detection",
                )
                a.data["incident"] = inc.id
                link(s, a, inc, "Incident")
                link(s, r, inc, "Incident")
                link(s, inc, campaigns[i % 8], "Campaign")
                timeline(s, inc, "Escalated", a.name, "Jordan Lee", st)
        # Closed cases provide a baseline for comparison with the current period.
        older = [x for x in iocs if x.created < ts - 15 * 86400]
        for i in range(min(226, len(older))):
            r = older[i]
            st = ts - rng.randint(6800, 14 * 86400)
            sev = pick(["Critical", "High", "Medium", "Critical"])
            a = add(
                s,
                o,
                "alerts",
                pick(names),
                "Resolved",
                sev,
                st,
                ioc=r.id,
                indicator=r.name,
                type=r.data["type"],
                confidence=r.data["confidence"],
                source=r.data["sources"][0],
                rule="Exact match",
                asset="GW-EDGE-01",
                owner=pick(people),
            )
            link(s, r, a, "Alert")
            if i % 3 == 0:
                inc = add(
                    s,
                    o,
                    "incidents",
                    a.name + " · Gateway review",
                    "Closed",
                    sev,
                    st + 150,
                    owner=a.data["owner"],
                    assets="GW-EDGE-01",
                    priority="P2",
                    team="Security Operations",
                    source=a.data["source"],
                    type="Detection",
                    resolution="Reviewed and contained in demo environment",
                )
                a.data["incident"] = inc.id
                link(s, a, inc, "Incident")
                link(s, r, inc, "Incident")
                timeline(s, inc, "Closed", "Synthetic training case", inc.data["owner"], st + 600)
        add(
            s,
            o,
            "watchlists",
            "Priority infrastructure",
            items=[x.id for x in iocs[:6]],
            threshold=70,
            notify=True,
            matches=0,
        )
        check_watch(s, iocs[0])
        generate(s, o, {"type": "Executive summary"}, people[0])
        for z in sources:
            log(s, o, "System", "Feed imported", "data-sources", z.id)


if __name__ == "__main__":
    seed()
