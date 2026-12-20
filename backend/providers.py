"""Passive intelligence only. Fetch provider exports, never an indicator URL."""

import base64
import ipaddress
import json
import os
import re
import threading
from urllib.parse import urlsplit
from concurrent.futures import ThreadPoolExecutor
import httpx
from .db import now, fail

PUBLIC = {
    "FEODO": ("Feodo Tracker", "https://feodotracker.abuse.ch/downloads/ipblocklist.json"),
    "EMERGING": (
        "Emerging Threats",
        "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
    ),
    "PHISHING": ("Phishing Army", "https://phishing.army/download/phishing_army_blocklist.txt"),
}
VENDORS = {
    "VirusTotal": "VT_API_KEY",
    "AbuseIPDB": "ABUSEIPDB_KEY",
    "MalwareBazaar": "ABUSECH_KEY",
    "URLhaus": "ABUSECH_KEY",
}
LISTS = {}
LOCKS = {k: threading.Lock() for k in PUBLIC}


def read(url, *, headers=None, params=None, body=None, form=None):
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.fragment
    ):
        fail("Invalid provider configuration")
    with httpx.stream(
        "POST" if body or form else "GET",
        url,
        params=params,
        headers=headers or {},
        json=body,
        data=form,
        timeout=12,
        follow_redirects=False,
    ) as res:
        res.raise_for_status()
        buf = bytearray()
        for block in res.iter_bytes(65536):
            if len(buf) + len(block) > 16 * 1024 * 1024:
                fail("Provider response exceeds 16 MB")
            buf.extend(block)
        return buf.decode("utf-8-sig")


def catalogue(key):
    with LOCKS[key]:
        cached = LISTS.get(key)
        if cached and now() - cached[0] < 900:
            return cached
        raw = read(PUBLIC[key][1])
        if key == "FEODO":
            obj = json.loads(raw)
            if not isinstance(obj, list):
                fail("Expected Feodo list")
            items = {
                str(ipaddress.ip_address(x["ip_address"])): {
                    "malware": str(x.get("malware", ""))[:80],
                    "asn": str(x.get("as_number", ""))[:30],
                    "organization": str(x.get("as_name", ""))[:100],
                    "country": str(x.get("country", ""))[:60],
                    "feedStatus": str(x.get("status", ""))[:40],
                }
                for x in obj
            }
        else:
            items = {}
            for line in raw.splitlines():
                v = line.split("#")[0].strip().lower().strip(".")
                if not v:
                    continue
                if key == "EMERGING":
                    try:
                        v = str(ipaddress.ip_address(v))
                    except ValueError:
                        continue
                elif len(v) > 253 or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,63}", v):
                    continue
                items[v] = None
            if not items:
                fail("No valid entries in public feed")
        LISTS[key] = (now(), items)
        return LISTS[key]


def public_status():
    def inspect(k):
        try:
            t, items = catalogue(k)
            return dict(alias=k, name=PUBLIC[k][0], status="Available", count=len(items), checked=t)
        except Exception:
            return dict(alias=k, name=PUBLIC[k][0], status="Unavailable", checked=now())

    with ThreadPoolExecutor(3) as pool:
        return list(pool.map(inspect, PUBLIC))


def listed(k, v, ctx):
    return dict(
        value=v,
        confidence=88,
        reputation="Malicious",
        tags=["blocklist"],
        context={**(ctx or {}), "reference": PUBLIC[k][0]},
    )


def eligible(v, t):
    if t in ("IPv4", "IPv6"):
        return ipaddress.ip_address(v).is_global
    if t in ("MD5", "SHA-1", "SHA-256"):
        return True
    if t in ("Domain", "URL"):
        host = urlsplit(v).hostname if t == "URL" else v
        try:
            return ipaddress.ip_address(host).is_global
        except ValueError:
            return not host.endswith(
                (
                    ".test",
                    ".localhost",
                    ".internal",
                    ".local",
                    ".invalid",
                    ".example",
                    ".home",
                    ".lan",
                    ".arpa",
                    ".onion",
                )
            )
    return False


def vendor(name, v, t):
    key = os.environ[VENDORS[name]]
    if name == "AbuseIPDB":
        d = json.loads(
            read(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": key, "Accept": "application/json"},
                params={"ipAddress": v, "maxAgeInDays": 90},
            )
        )["data"]
        n = int(d["abuseConfidenceScore"])
        return dict(
            reputation="Malicious" if n >= 80 else "Suspicious" if n >= 25 else "Unknown",
            confidence=n,
            reports=d.get("totalReports"),
            country=d.get("countryCode"),
            isp=d.get("isp"),
        )
    if name == "VirusTotal":
        cat = {
            "IPv4": "ip_addresses",
            "IPv6": "ip_addresses",
            "Domain": "domains",
            "URL": "urls",
        }.get(t, "files")
        ref = base64.urlsafe_b64encode(v.encode()).decode().rstrip("=") if t == "URL" else v
        a = json.loads(
            read("https://www.virustotal.com/api/v3/" + cat + "/" + ref, headers={"x-apikey": key})
        )["data"]["attributes"]
        stats = a.get("last_analysis_stats", {})
        bad = int(stats.get("malicious", 0))
        context = dict(
            country=a.get("country"),
            asn=a.get("asn"),
            organization=a.get("as_owner"),
            detections=bad,
            engines=sum(stats.values()),
            analysisDate=a.get("last_analysis_date"),
        )
        # Summarise passive vendor history without exposing contact details or infrastructure.
        if a.get("last_dns_records"):
            context["dns"] = str(len(a["last_dns_records"])) + " records in provider history"
        if a.get("whois_date"):
            context["whoisDate"] = a["whois_date"]
        if a.get("creation_date"):
            context["registrationDate"] = a["creation_date"]
        if a.get("last_https_certificate"):
            context["certificateExpiry"] = (
                a["last_https_certificate"].get("validity", {}).get("not_after")
            )
        return dict(
            reputation="Malicious"
            if bad >= 3
            else "Suspicious"
            if bad or stats.get("suspicious")
            else "Unknown",
            confidence=min(98, 55 + bad * 7) if bad else 40,
            **context,
        )
    if name == "URLhaus":
        d = json.loads(
            read("https://urlhaus-api.abuse.ch/v1/url/", form={"url": v}, headers={"Auth-Key": key})
        )
        return abuse_response(d, False)
    d = json.loads(
        read(
            "https://mb-api.abuse.ch/api/v1/",
            headers={"Auth-Key": key},
            form={"query": "get_info", "hash": v},
        )
    )
    return abuse_response(d, True)


def abuse_response(d, mb):
    if d.get("query_status") in ("hash_not_found", "no_results"):
        return dict(reputation="Unknown", confidence=0)
    if d.get("query_status") != "ok":
        raise ValueError("Provider rejected request")
    return dict(
        reputation="Malicious",
        confidence=95,
        malware=d["data"][0].get("signature") if mb else d.get("threat"),
    )


def lookup(v, t):
    host = urlsplit(v).hostname if t == "URL" else v
    ip = t in ("IPv4", "IPv6")
    hashes = t in ("MD5", "SHA-1", "SHA-256")
    results = []
    if os.getenv("PUBLIC_REPUTATION", "1") == "1":
        for key in ["EMERGING", "FEODO"] if ip else ["PHISHING"] if t in ("Domain", "URL") else []:
            try:
                ts, items = catalogue(key)
                match = host in items
                results.append(
                    dict(
                        provider=PUBLIC[key][0],
                        checked=ts,
                        status="Listed" if match else "No listing",
                        reputation="Malicious" if match else "Unknown",
                        confidence=88 if match else 0,
                        **(items.get(host) or {}),
                    )
                )
            except Exception:
                results.append(dict(provider=PUBLIC[key][0], status="Unavailable"))
    if eligible(v, t) and os.getenv("ALLOW_VENDOR_LOOKUPS") == "1":
        for n, ok in [
            ("VirusTotal", True),
            ("AbuseIPDB", ip),
            ("URLhaus", t == "URL" and os.getenv("ALLOW_URL_LOOKUPS") == "1"),
            ("MalwareBazaar", hashes),
        ]:
            if (
                not ok
                or not os.getenv(VENDORS[n])
                or t == "URL"
                and os.getenv("ALLOW_URL_LOOKUPS") != "1"
            ):
                continue
            try:
                results.append(
                    dict(
                        provider=n,
                        status="Checked",
                        checked=now(),
                        **{k: x for k, x in vendor(n, v, t).items() if x is not None},
                    )
                )
            except httpx.HTTPStatusError as exc:
                results.append(
                    dict(
                        provider=n,
                        status="No listing" if exc.response.status_code == 404 else "Unavailable",
                    )
                )
            except Exception:
                results.append(dict(provider=n, status="Unavailable"))
    return results


class LiveFeed:
    def __init__(self, r):
        self.source = r

    def test(self):
        return f"{len(self.fetch())} indicators available in this batch"

    def fetch(self):
        from .intel import parse_feed

        key = self.source.data["endpoint"]
        if key in ("FEODO", "EMERGING"):
            _, items = catalogue(key)
            return [listed(key, v, ctx) for v, ctx in items.items()]
        mode = self.source.data.get("type", "JSON")
        url = os.environ.get("FEED_" + key, "")
        token = os.getenv("TOKEN_" + key)
        headers = {"Authorization": "Bearer " + token} if token else {}
        if mode == "MISP":
            if token:
                headers["Authorization"] = token
            headers["Accept"] = "application/json"
            doc = json.loads(
                read(
                    url,
                    headers=headers,
                    body={
                        "returnFormat": "json",
                        "type": ["ip-src", "ip-dst", "domain", "url", "sha256", "md5", "sha1"],
                        "to_ids": 1,
                        "limit": 2000,
                    },
                )
            )
            items = doc.get("response", doc) if isinstance(doc, dict) else doc
            return parse_feed(json.dumps(items))
        if mode == "STIX/TAXII":
            headers["Accept"] = "application/taxii+json;version=2.1"
            out = []
            params = {"limit": 500}
            for _ in range(20):
                raw = read(url, headers=headers, params=params)
                obj = json.loads(raw)
                out.extend(parse_feed(raw))
                if not obj.get("more"):
                    return out
                if not obj.get("next"):
                    fail("Missing TAXII page token")
                params["next"] = obj["next"]
            fail("TAXII window too large. Narrow the configured feed.")
        if mode == "OpenCTI":
            out = []
            cursor = None
            for _ in range(20):
                body = {
                    "query": "query Indicators($after: ID){ indicators(first: 250, after: $after) { edges {node { pattern confidence }} pageInfo {hasNextPage endCursor} } }",
                    "variables": {"after": cursor},
                }
                d = json.loads(read(url, headers=headers, body=body))["data"]["indicators"]
                out.extend(parse_feed(json.dumps([x["node"] for x in d["edges"]])))
                if not d["pageInfo"]["hasNextPage"]:
                    return out
                cursor = d["pageInfo"]["endCursor"]
            fail("OpenCTI window too large")
        if mode in ["URLhaus", "MalwareBazaar", "Abuse.ch"] and token:
            headers = {"Auth-Key": token}
        return parse_feed(read(url, headers=headers))
