# NemesIIS rapid response pack

Free tools to find, confirm and hunt exposure to **NemesIIS (CVE-2026-142748)**
and the related **CVE-2026-105519** and **CVE-2026-145705 (IIS2Bleed)**, the IIS /
classic ASP.NET vulnerabilities exploited in December 2026. The two related ones are
Windows fixes with no published IOCs: the pack checks their patch level and says what
little they leave to look for. Built from the method we use at Protos Labs, packaged so you can
run it without our platform.

| Path | What it is |
|---|---|
| `scripts/nemesiis_check.py` | Remote exposure scanner. Python 3.8+, no dependencies. One ordinary `GET /` per target. |
| `scripts/nemesiis_host_check.ps1` | Read-only host check, run on each IIS server: patch status, classic ASP.NET apps, machine keys, HTTP/2 and HTTP/3, compromise signals. Windows PowerShell 5.1. |
| `SKILL.md` | The same method as an agent skill. Drop the folder into any agent that loads `SKILL.md` skills. |
| `references/indicators.md` | Confirmed facts, updates and host indicators, with sources, plus our lab measurements. |
| `detections/` | Hunting rules for your SIEM or EDR: Sigma, KQL for Microsoft Defender XDR and Microsoft Sentinel, and Splunk SPL. Built from `references/indicators.md` and the host check's process lists; graded like the host check where it looks for the same signal. |
| `tests/test_lab.py` | Synthetic lab: mock servers for each real-world case, asserting the scanner's verdict. |
| `tests/test_detections.py` | Runs every detection rule over synthetic events: Sigma in SQLite, KQL in the Kusto emulator, SPL in Splunk. |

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
| `BELOW_FIXED_BUILD` | CVE-2026-105519 and IIS2Bleed: Windows is older than the first fixed build. These are judged by build, because any later monthly Windows update also carries the fix. |
| `NO_FIX` | Microsoft lists no update for this Windows version. Isolate or migrate. |
| `NO_FIX_LISTED` | CVE-2026-105519 and IIS2Bleed: Microsoft lists no update for this Windows version. Not listed is not the same as not affected. |
| `CHECK_MSRC` | This pack's sources do not name the update for this combination. Look it up. |
| `NO_CLASSIC_ASPNET_FOUND` | No IIS application on this server runs classic ASP.NET. Not used for IIS2Bleed, which is in HTTP.sys whatever the applications are. |

Compromise verdict:

| Verdict | Meaning |
|---|---|
| `SIGNALS_FOUND` | At least one strong signal. Treat the server as an incident. |
| `REVIEW` | Only medium signals, such as `w3wp.exe` starting `cmd.exe`, `powershell.exe` or `whoami.exe` (some legacy apps do), another unusual child, or Cygwin. Check them. |
| `NONE_FOUND` | Nothing found, and process history was available. |
| `NOT_CHECKED` | No process history (no Sysmon, no Security 4688), or the logs could not be read. Hunt with your EDR. |

The output also says how far back the process logs actually go.

## 3. Hunt across your estate (SIEM or EDR)

The host check looks at one server. To hunt every server at once, load the rules in
`detections/` into your SIEM or EDR. Each rule covers one signal from
`references/indicators.md` or the host check, in four forms with the same file name:

| Folder | For | Reads |
|---|---|---|
| `detections/sigma/` | Any SIEM, through a Sigma converter | Sysmon field names; Security 4698 for the task rule |
| `detections/kql/defender_xdr/` | Microsoft Defender XDR advanced hunting | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceEvents` |
| `detections/kql/sentinel/` | Microsoft Sentinel | ASIM parsers (`imProcessCreate`, `imFileEvent`, `imNetworkSession`, `imDns`) and `SecurityEvent` |
| `detections/splunk/` | Splunk | Sysmon and Windows Security events, with the Splunk Sysmon and Windows add-ons |

Grades follow `references/indicators.md`; where the host check looks for the same
signal, they match its grade. In the rule files strong is `level: high`, and medium and
lead are `level: medium`.

| Grade | Rules | What to do |
|---|---|---|
| Strong | Payload marker strings in the `w3wp.exe` tree; `set /a` canary or `o_` output file under `w3wp.exe`; commands that read the ASP.NET machine keys; `w3wp.exe` starting a download tool; `w3wp.exe` starting `MSBuild.exe`, `notepad.exe` or the Autohunt worm's loader, or `MSBuild.exe` running a `DeviceHealth_` project; `w3wp.exe` compiling outside `Temporary ASP.NET Files`; `_vti_` web shell; post-exploitation files (`o_` + 6 characters + `.txt`, the fake Edge task scripts, GodPotato); fake `MicrosoftEdgeUpdateTask` task (command line and task registration); the Autohunt worm's `WinDefUpd` tasks; GodPotato download or run; processes with a reported hash | Treat the server as an incident, as for `SIGNALS_FOUND`. |
| Medium | `w3wp.exe` starting `vbc.exe`; `w3wp.exe` starting a shell or recon tool; any other unusual `w3wp.exe` child; Invoke-ConPtyShell, NukeRAT or Cygwin on disk | Check it, as for `REVIEW`. Some applications do this legitimately. |
| Lead | Reported IP addresses and domains | Addresses change hands; confirm with other evidence. |

Run the host check on any server a rule fires on. `w3wp.exe` starting `vbc.exe` is
strong on a server with no VB.NET code and normal after a deploy: the host check tells
whether the server has VB.NET code, and your change log tells whether anything was
deployed at that time. Search from the first exposure date onward.

A rule only sees what your logging records. Without it, no hits means "not checked",
not "clean":

- Process rules: Sysmon event 1, Security 4688 with command lines, or an EDR.
- File rules: Sysmon event 11 or an EDR. They match files being created, not deleted.
- IP rule: Sysmon event 3, an EDR, or a network source for Sentinel's ASIM.
- DNS rule: Sysmon event 22, an EDR, or a DNS source for Sentinel's ASIM.
- Task rules (4698): "Audit Other Object Access Events" turned on.
- Hash rule: Sysmon set to record SHA256. It matches a process's own executable, so
  only the reported executables can match; search for the scripts, the web shell and
  the data files by hash in your EDR's file inventory.

Microsoft Defender Antivirus blocks some of this activity before it runs: in our lab, the
`NEMESIIS-CMD-BEGIN` marker command and the `certutil` GodPotato download. Sysmon then records
no process, but Security 4688 does, so on servers with Defender keep 4688 with command lines on,
and check Defender's own detections as well.

Signs that an attacker kept a server after patching are files and accounts, not events,
so no rule covers them: check by hand the items graded `check` in `references/indicators.md`.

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
   - The detection rules: `tests/test_detections.py` (needs `pysigma` 1.x and
     `pysigma-backend-sqlite`) runs every rule over hand-picked synthetic events, each
     naming the rules that must match it, including near misses that must not. It runs
     the Sigma rules in SQLite, the KQL in the Kusto emulator (`--kusto`) and the SPL in
     Splunk (`--splunk`), both in Docker; it refuses to report a pass without both
     unless given `--sigma-only`. It also checks that each IOC rule holds exactly the
     IPs, domains and hashes in `references/indicators.md`, and that the `w3wp.exe`
     child lists match the host check's. `--scenario` adds four weeks of synthetic
     telemetry from a small estate (8 servers, 20 workstations) with one intrusion,
     about 280,000 events, and checks that every form tested returns the same matches.
   - The detection rules on that lab server (2026-12-14): harmless stand-ins for each
     behaviour, started by a test page in its own IIS app pool (a renamed `whoami.exe`
     as GodPotato, placeholder files, a fake Edge task, an IOC domain mapped to
     `127.0.0.1`), after half an hour of normal traffic. We ran every rule over the
     889 real Sysmon and Security events this produced, in all four forms. Each rule
     matched exactly the planted events it should; none matched the near misses (the
     real Edge tasks, lower-case `nemesiis`, `_vti_` with five hex characters) or the
     normal traffic; a normal page compile hit only the medium `vbc.exe` rule.
   - The rules added on 2026-12-16, on that lab server the same day: stand-ins for the
     machine-key commands, the new markers, the payload launchers and the worm's tasks,
     with near misses (`findstr` for `password`, MSBuild outside IIS, a `WinDefUpdate`
     task). Every rule in all four forms matched exactly what was planted, and the host
     check reported each planted signal and none of the near misses.
   - The checks for the two related CVEs, on that lab server on 2026-12-21: each patch
     state was reported correctly from the Windows build, one fixed and one not. With a
     test copy standing in for an unpatched server, a test site bound to localhost with
     made-up fixed keys and an HTTPS binding raised the IIS2Bleed key finding; with
     HTTP/2 turned off, or without the HTTPS binding, it did not.
   - Not yet proven on real events: the IP and hash rules (that would need real
     attacker traffic or malware), and the rules inside real Defender XDR, Sentinel
     or Splunk. The KQL and SPL ran over the lab events in the Kusto emulator and in
     Splunk, with plain tables standing in for Sentinel's ASIM parsers and search-time
     JSON fields for the Splunk add-ons.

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
