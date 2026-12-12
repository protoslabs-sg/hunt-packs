# nemesiis-check

Free tools to find and hunt exposure to **NemesIIS (CVE-2026-142748)** and
**CVE-2026-105519**, the IIS / classic ASP.NET vulnerabilities exploited in
December 2026. Built from the method we use at Protos Labs, packaged so you can
run it without our platform.

| Path | What it is |
|---|---|
| `scripts/nemesiis_check.py` | Exposure scanner. Python 3.8+, no dependencies. One ordinary `GET /` per target. |
| `SKILL.md` | The same method as an agent skill. Drop the folder into any agent that loads `SKILL.md` skills. |
| `references/indicators.md` | Confirmed facts, updates and host indicators, with sources. |
| `tests/test_lab.py` | Synthetic lab: mock servers for each real-world case, asserting the scanner's verdict. |

## Quick start

    python3 scripts/nemesiis_check.py www.example.com 10.0.0.5:8080 https://portal.example.com
    python3 scripts/nemesiis_check.py -f targets.txt --json > results.jsonl

Exit code 2 means at least one affected stack was found, which is useful in CI or cron.

Only scan systems you own or are authorised to test.

## Our validation approach

We separate what can be proven from outside from what can only be proven on the host, and we never send exploit traffic to prove a point.

1. **Fingerprint safely.** One normal request. Classic ASP.NET leaves marks a
   browser sees anyway: `X-AspNet-Version`, `ASP.NET_SessionId` / `.ASPXAUTH`
   cookies, `__VIEWSTATE`, `WebResource.axd`, `.aspx` links and redirects.
2. **Classify honestly.** `X-Powered-By: ASP.NET` alone proves nothing: IIS adds
   it to ASP.NET Core sites too. A bare IIS banner is `POSSIBLE`, never "safe".
   IIS 8.5 or older with classic ASP.NET has no update, so it is flagged first.
3. **Confirm on the host.** Patch level, restart, and .NET version come from the
   host or your patch tooling. Nothing remote can tell you a server is patched.
4. **Hunt by behaviour.** Look at what the IIS worker process started, not at
   web logs (IIS logs never record the request body). See `references/indicators.md`.
5. **Remediate completely.** Update, restart, isolate what can't be updated, and
   replace machine keys if compromise is suspected.
6. **Prove the check before trusting it.** `tests/test_lab.py` runs a mock server
   per case (classic Web Forms, Server 2012 R2, ASP.NET Core behind IIS,
   stripped headers, Web Forms behind a proxy, `.aspx` login redirect, forms-auth
   cookie, a page linking to another site's `.aspx`, nginx, Apache) and asserts each verdict and that the target saw
   exactly one `GET /`. We also ran it against live public IIS sites before
   release, to confirm it reads what real servers send.

    python3 tests/test_lab.py

## What a result does not mean

- `AFFECTED_STACK` does not mean vulnerable. It means "this runs the affected
  technology; confirm it is updated".
- `NOT_DETECTED` does not mean safe. A reverse proxy or a static home page can
  hide the app. Scan app paths you know about, and use your asset inventory.

## Disclaimer

Provided as is, for defensive use. Check Microsoft's Security Update Guide for
the current list of updates before acting.
