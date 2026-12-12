# NemesIIS rapid response pack

Free tools to find, confirm and hunt exposure to **NemesIIS (CVE-2026-142748)**
and **CVE-2026-105519**, the IIS / classic ASP.NET vulnerabilities exploited in
December 2026. Built from the method we use at Protos Labs, packaged so you can
run it without our platform.

| Path | What it is |
|---|---|
| `scripts/nemesiis_check.py` | Remote exposure scanner. Python 3.8+, no dependencies. One ordinary `GET /` per target. |
| `scripts/nemesiis_host_check.ps1` | Read-only host check, run on each IIS server: patch status, classic ASP.NET apps, machine keys, compromise signals. Windows PowerShell 5.1. |
| `SKILL.md` | The same method as an agent skill. Drop the folder into any agent that loads `SKILL.md` skills. |
| `references/indicators.md` | Confirmed facts, updates and host indicators, with sources, plus our lab measurements. |
| `tests/test_lab.py` | Synthetic lab: mock servers for each real-world case, asserting the scanner's verdict. |

Only scan or run these on systems you own or are authorised to test.

## 1. Find exposed servers (remote)

    python3 scripts/nemesiis_check.py www.example.com 10.0.0.5:8080 https://portal.example.com
    python3 scripts/nemesiis_check.py -f targets.txt --json > results.jsonl

| Verdict | Meaning |
|---|---|
| `AFFECTED_STACK_NO_FIX` | Classic ASP.NET on IIS 8.5 or older (Server 2012 R2 or older). No update listed. |
| `AFFECTED_STACK` | Classic ASP.NET found. Confirm the update on the host. |
| `POSSIBLE` | IIS or `X-Powered-By: ASP.NET` only; classic ASP.NET not confirmed. |
| `NOT_DETECTED` | No IIS or ASP.NET signals in the response. |

Exit code 2 means at least one affected stack was found, which is useful in CI or cron.

## 2. Check each server (on the host)

As Administrator. It changes nothing, though reading files can update their
last-access time, so take a forensic image first if the server may be evidence.

    powershell -ExecutionPolicy Bypass -File .\scripts\nemesiis_host_check.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\nemesiis_host_check.ps1 -Json | Out-File -Encoding utf8 host.json

Windows PowerShell 5.1 writes that file with a byte-order mark; in Python read it with `encoding="utf-8-sig"`.

Patch verdict, per CVE:

| Verdict | Meaning |
|---|---|
| `PATCHED` | The update listed for this Windows / .NET version is installed and in effect. |
| `PATCHED_RESTART_NEEDED` | Installed, but a restart is pending or has not happened since. |
| `KB_NOT_FOUND` | Not installed, or replaced by a later .NET update. Confirm in your patch tool. |
| `NO_FIX` | Microsoft lists no update for this Windows version. Isolate or migrate. |
| `CHECK_MSRC` | This pack's sources do not name the update for this combination. Look it up. |
| `NO_CLASSIC_ASPNET_FOUND` | No IIS application on this server runs classic ASP.NET. |

Compromise verdict:

| Verdict | Meaning |
|---|---|
| `SIGNALS_FOUND` | At least one strong signal. Treat the server as an incident. |
| `REVIEW` | Only medium signals, such as `w3wp.exe` starting `cmd.exe`, `powershell.exe` or `whoami.exe` (some legacy apps do), another unusual child, or Cygwin. Check them. |
| `NONE_FOUND` | Nothing found, and process history was available. |
| `NOT_CHECKED` | No process history (no Sysmon, no Security 4688), or the logs could not be read. Hunt with your EDR. |

The output also says how far back the process logs actually go.

## Our validation approach

We separate what can be proven from outside from what can only be proven on the
host, and we never send exploit traffic to prove a point.

1. **Fingerprint safely.** One normal request. Classic ASP.NET leaves marks a
   browser sees anyway: `X-AspNet-Version`, `ASP.NET_SessionId` / `.ASPXAUTH`
   cookies, `__VIEWSTATE`, `WebResource.axd`, `.aspx` links and redirects.
2. **Classify honestly.** `X-Powered-By: ASP.NET` alone proves nothing: IIS adds
   it to ASP.NET Core sites too. A bare IIS banner is `POSSIBLE`, never "safe".
3. **Confirm on the host.** Patch level and restart come from the host. Nothing
   remote can tell you a server is patched.
4. **Hunt by behaviour.** Look at what the IIS worker process started, not at
   web logs (IIS logs never record the request body).
5. **Remediate completely.** Update, restart, isolate what can't be updated, and
   replace machine keys if compromise is suspected.
6. **Prove every check before trusting it.**
   - The scanner: `python3 tests/test_lab.py` runs 11 mock-server cases and
     asserts each verdict and that the target saw exactly one `GET /`. We also
     ran it against live public IIS sites and against a Windows Server 2022,
     IIS 10, .NET 4.8 server with a Web Forms page in our lab.
   - The host check, on that lab server: clean (`PATCHED`, `NONE_FOUND`); a
     pending restart; an ASP.NET Core app beside the classic one; a fake
     `MicrosoftEdgeUpdateTask` task on its own; a page making `w3wp.exe` run
     `whoami` (`REVIEW`) and `ping`; marker strings compiled into a page; a placeholder
     `GodPotato-NET4.exe`; compiler history with the VB page removed; process
     history from Sysmon, from Security 4688 with and without command lines,
     and with no logging at all. Each gave the expected verdict, and the server
     went back to `NONE_FOUND` once the stand-ins and their log entries were
     removed.
   - Not yet run on Server 2012, 2016, 2019 or 2025, on a server missing the
     update, or with IIS shared configuration.

## What normal looks like

Measured with Sysmon on the lab server: classic ASP.NET compiles a page the
first time it is requested and again after it changes. Each compile makes
`w3wp.exe` start `csc.exe` (C#) or `vbc.exe` (VB.NET) with a command line
pointing into `Temporary ASP.NET Files\...\*.cmdline`, and the compiler starts
`cvtres.exe` and `conhost.exe`. Recycling the app pool without a change compiles
nothing. So `w3wp.exe` starting `vbc.exe` is suspicious when the server has no
VB.NET code, or when nothing was deployed or changed at that time. The
compiler's source and `.cmdline` files are deleted afterwards; only the compiled
`App_Web_*.dll` files stay, which is why the host check searches them.

## What a result does not mean

- `AFFECTED_STACK` does not mean vulnerable. It means "this runs the affected
  technology; confirm it is updated".
- `NOT_DETECTED` does not mean safe. A reverse proxy or a static home page can
  hide the app. Scan app paths you know about, and use your asset inventory.
- `NONE_FOUND` covers only what the logs still hold. Check the coverage date.

## Disclaimer

Provided as is, for defensive use. Check Microsoft's Security Update Guide for
the current list of updates before acting.
