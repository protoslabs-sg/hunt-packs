#!/usr/bin/env python3
"""Find web servers running the stack affected by NemesIIS (CVE-2026-142748)
and CVE-2026-105519: classic ASP.NET on .NET Framework, hosted on IIS.

Sends ONE ordinary `GET /` per target and reads the response. No exploit
payload, no login attempt, no state change. It cannot tell whether a server is
patched; nobody can tell that safely from outside. Confirm patch level on the
host. Scan only systems you own or are authorised to test.

Requires Python 3.8+, standard library only.

    python3 nemesiis_check.py www.example.com 10.0.0.5:8080 https://portal.example.com
    python3 nemesiis_check.py -f targets.txt --json > results.jsonl

Exit code: 0 nothing affected found, 2 at least one affected stack found, 1 usage error.
"""
import argparse
import concurrent.futures
import http.client
import json
import re
import ssl
import sys
from urllib.parse import urlparse

MAX_BODY = 256 * 1024
UA = "nemesiis-check/1.0 (+exposure check; single GET)"

# Markers only classic ASP.NET (System.Web on .NET Framework) emits.
BODY_MARKERS = [
    (re.compile(rb'name="__VIEWSTATE"', re.I), "body:__VIEWSTATE"),
    (re.compile(rb"__EVENTVALIDATION", re.I), "body:__EVENTVALIDATION"),
    (re.compile(rb"WebResource\.axd", re.I), "body:WebResource.axd"),
    (re.compile(rb"ScriptResource\.axd", re.I), "body:ScriptResource.axd"),
]
# href/src/action values ending in .aspx; only same-site ones count as evidence.
ASPX_ATTR = re.compile(rb"""(?:href|src|action)\s*=\s*["']([^"'\s>]*?\.aspx)\b""", re.I)


def same_site_aspx(body, host):
    for m in ASPX_ATTR.finditer(body):
        link = m.group(1).decode("latin-1")
        if not re.match(r"(?i)^(?:[a-z][a-z0-9+.-]*:)?//", link):
            return True
        if host and (urlparse(link if ":" in link.split("/")[0] else "http:" + link).hostname or "").lower() == host.lower():
            return True
    return False

# IIS version -> Windows Server, and whether Microsoft lists an update.
IIS_OS = {
    "10.0": ("Windows Server 2016 / 2019 / 2022 / 2025", True),
    "8.5": ("Windows Server 2012 R2", False),
    "8.0": ("Windows Server 2012", False),
    "7.5": ("Windows Server 2008 R2 (end of life)", False),
    "7.0": ("Windows Server 2008 (end of life)", False),
}

VERDICTS = {
    "AFFECTED_STACK_NO_FIX": "Classic ASP.NET on an OS with no update listed. Isolate or migrate now.",
    "AFFECTED_STACK": "Classic ASP.NET found. Confirm the December 2026 updates are installed on the host.",
    "POSSIBLE": "IIS or ASP.NET seen but classic ASP.NET not confirmed (headers may be stripped). Check on the host.",
    "NOT_DETECTED": "No IIS or ASP.NET signals in the response.",
    "ERROR": "No response.",
}


def fetch(scheme, host, port, timeout):
    if scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", "/", headers={"User-Agent": UA, "Accept": "*/*", "Connection": "close"})
        resp = conn.getresponse()
        headers = [(k.lower(), v) for k, v in resp.getheaders()]
        body = resp.read(MAX_BODY)
        return resp.status, headers, body
    finally:
        conn.close()


def classify(status, headers, body, host=None):
    hv = {}
    for k, v in headers:
        hv.setdefault(k, []).append(v)
    server = "; ".join(hv.get("server", []))
    powered = "; ".join(hv.get("x-powered-by", []))
    cookies = "; ".join(hv.get("set-cookie", []))
    location = "; ".join(hv.get("location", []))

    m = re.search(r"Microsoft-IIS/([\d.]+)", server)
    iis_version = m.group(1) if m else None

    classic = []
    if hv.get("x-aspnet-version"):
        classic.append("header:X-AspNet-Version=" + hv["x-aspnet-version"][0])
    if hv.get("x-aspnetmvc-version"):
        classic.append("header:X-AspNetMvc-Version")
    if re.search(r"ASP\.NET_SessionId=", cookies, re.I):
        classic.append("cookie:ASP.NET_SessionId")
    if re.search(r"\.ASPXAUTH|\.ASPXFORMSAUTH", cookies, re.I):
        classic.append("cookie:.ASPXAUTH")
    if re.search(r"\.aspx\b", location, re.I):
        classic.append("header:Location->.aspx")
    for rx, label in BODY_MARKERS:
        if rx.search(body):
            classic.append(label)
    if same_site_aspx(body, host):
        classic.append("body:.aspx link")

    weak = []
    if iis_version or "microsoft-iis" in server.lower():
        weak.append("header:Server=" + server)
    # IIS adds this header to every site by default, ASP.NET Core sites included,
    # so on its own it does not prove classic ASP.NET.
    if "asp.net" in powered.lower():
        weak.append("header:X-Powered-By=" + powered)

    os_name, fix_listed = IIS_OS.get(iis_version, (None, None))
    if classic:
        verdict = "AFFECTED_STACK_NO_FIX" if fix_listed is False else "AFFECTED_STACK"
    elif weak:
        verdict = "POSSIBLE"
    else:
        verdict = "NOT_DETECTED"
    return {
        "http_status": status,
        "server": server or None,
        "iis_version": iis_version,
        "windows_estimate": os_name,
        "verdict": verdict,
        "meaning": VERDICTS[verdict],
        "classic_aspnet_evidence": classic,
        "other_evidence": weak,
    }


def parse_target(t):
    t = t.strip()
    if "://" in t:
        u = urlparse(t)
        scheme = u.scheme.lower()
        return [(scheme, u.hostname, u.port or (443 if scheme == "https" else 80))]
    m = re.fullmatch(r"\[?([^\]]+?)\]?:(\d+)", t)
    if m and ":" not in m.group(1) or (m and t.startswith("[")):
        port = int(m.group(2))
        scheme = "https" if port in (443, 8443) else "http"
        return [(scheme, m.group(1), port)]
    return [("https", t, 443), ("http", t, 80)]


def check(target, timeout):
    results, errors = [], []
    for scheme, host, port in parse_target(target):
        base = {"target": target, "url": f"{scheme}://{host}:{port}/"}
        try:
            status, headers, body = fetch(scheme, host, port, timeout)
        except Exception as e:  # noqa: BLE001 - any network failure is reported, not raised
            errors.append({**base, "verdict": "ERROR", "meaning": VERDICTS["ERROR"],
                           "error": f"{type(e).__name__}: {e}"})
            continue
        results.append({**base, **classify(status, headers, body, host)})
    return results or errors


RANK = ["AFFECTED_STACK_NO_FIX", "AFFECTED_STACK", "POSSIBLE", "NOT_DETECTED", "ERROR"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("targets", nargs="*", help="host, host:port or URL")
    ap.add_argument("-f", "--file", help="file with one target per line (# comments allowed)")
    ap.add_argument("--json", action="store_true", help="print one JSON object per result")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--workers", type=int, default=16)
    a = ap.parse_args(argv)

    targets = list(a.targets)
    if a.file:
        with open(a.file) as fh:
            targets += [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]
    if not targets:
        ap.print_usage(sys.stderr)
        return 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=a.workers) as pool:
        rows = [r for rs in pool.map(lambda t: check(t, a.timeout), targets) for r in rs]
    rows.sort(key=lambda r: (RANK.index(r["verdict"]), r["url"]))

    if a.json:
        for r in rows:
            print(json.dumps(r))
    else:
        for r in rows:
            print(f"{r['verdict']:<22} {r['url']}")
            print(f"{'':<22} {r['meaning']}")
            if r.get("windows_estimate"):
                print(f"{'':<22} IIS {r['iis_version']} -> {r['windows_estimate']}")
            ev = r.get("classic_aspnet_evidence") or r.get("other_evidence")
            if ev:
                print(f"{'':<22} evidence: {', '.join(ev)}")
            if r.get("error"):
                print(f"{'':<22} {r['error']}")
        counts = {v: sum(r["verdict"] == v for r in rows) for v in RANK}
        print("\n" + "  ".join(f"{k}={v}" for k, v in counts.items()))
    return 2 if any(r["verdict"].startswith("AFFECTED") for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
