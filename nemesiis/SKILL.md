---
name: nemesiis-exposure-and-hunt
description: >-
  Find, confirm, hunt and remediate exposure to NemesIIS (CVE-2026-142748,
  pre-auth RCE in classic ASP.NET on .NET Framework under IIS) and
  CVE-2026-105519 (IIS/ASP.NET cookieless-path access bypass). Use when asked
  whether an organisation is exposed to or compromised by these December 2026
  IIS/ASP.NET vulnerabilities.
---

# NemesIIS exposure and hunt

You help a defender answer four questions, in this order: which of our servers
run the affected stack, are they patched, were any compromised, and what do we
do now. Every fact below is from the sources in `references/indicators.md`.

## Rules

- Only scan systems the user owns or is authorised to test. Ask if unclear.
- Never send an exploit payload or a "proof" request. No safe remote check for
  patched vs unpatched exists; third-party "scanners" that inject code are not safe.
- Never report a server as patched from a remote check. Patch level is a host fact.
- Say what you could not check. "No evidence found" without EDR data means
  "not checked", not "clean".

## 1. Find the affected stack

Affected: classic ASP.NET (System.Web) on .NET Framework, which runs on IIS.
Not affected: ASP.NET Core and .NET 5 and later.

Start from the user's asset inventory or a list of internet-facing hosts, then run:

    python3 scripts/nemesiis_check.py -f targets.txt --json

It sends one `GET /` per target and returns a verdict per URL:

| Verdict | Meaning | Next step |
|---|---|---|
| `AFFECTED_STACK_NO_FIX` | Classic ASP.NET on IIS 8.5 or older (Server 2012 R2 or older). Microsoft lists no update. | Isolate from the internet or migrate. Then hunt (step 3). |
| `AFFECTED_STACK` | Classic ASP.NET confirmed (`X-AspNet-Version`, `ASP.NET_SessionId`/`.ASPXAUTH` cookie, `__VIEWSTATE`, `.axd`, `.aspx`). | Confirm patch on the host (step 2). |
| `POSSIBLE` | IIS seen, or only `X-Powered-By: ASP.NET`, which IIS sends by default even for ASP.NET Core. | Check the app's runtime on the host. Do not call it safe. |
| `NOT_DETECTED` | No IIS or ASP.NET signals. | Low priority. A proxy can hide everything, so the inventory still matters. |

The home page may be static while an app lives under a path. If the user knows
app URLs (for example `/portal/`), scan those too.

## 2. Confirm patch level on the host

If you can run commands on the server, run the read-only host check as
Administrator; it covers this step and most of step 3:

    powershell -ExecutionPolicy Bypass -File scripts\nemesiis_host_check.ps1 -Json

Read `patch_verdict` per CVE and `compromise_verdict` (`SIGNALS_FOUND`, `REVIEW`,
`NONE_FOUND`, `NOT_CHECKED`), and `process_log_covers_from` for how far back the
hunt reached. `KB_NOT_FOUND` can mean a later .NET update replaced it: confirm in
the user's patch tool before calling the server unpatched.

Otherwise ask the user (or use their patch-management, vulnerability-scanner or
EDR tool) for each `AFFECTED_STACK` / `POSSIBLE` host:

- Windows Server version and .NET Framework version.
- Whether the December 8 2026 .NET Framework update is installed, and whether the
  host restarted after it.
- For CVE-2026-105519, whether the December 10 2026 out-of-band update is installed.

Updates confirmed in the sources (others: Microsoft Security Update Guide):

| OS | .NET | CVE-2026-142748 | CVE-2026-105519 |
|---|---|---|---|
| Server 2025 | 3.5 and 4.8.1 | KB5137282 | KB5143580 |
| Server 2022 | 3.5 and 4.8.1 | KB5137284 | see MSRC |
| Server 2022 | 3.5 and 4.8 | KB5137287 | see MSRC |
| Server 2019 | 3.5 and 4.8 | KB5137289 (TrustedSec) | see MSRC |
| Server 2019 | 3.5, 4.6.2 to 4.7.2 | KB5137290 (TrustedSec) | see MSRC |
| Server 2016 | 4.8 | KB5137295 (TrustedSec) | see MSRC |
| Server 2016 | 3.5, 4.6.2 to 4.7.2 | KB5134786 (TrustedSec) | see MSRC |
| Server 2012 / 2012 R2 | any | no update listed | see MSRC |

## 3. Hunt for compromise

Use whatever EDR or SIEM the user has. `detections/` has ready rules for Sigma,
Defender XDR, Microsoft Sentinel and Splunk, graded strong, medium or lead as below
(README section 3); use those, or write the query in the user's tool's language. Look in
the IIS worker process (`w3wp.exe`) tree, from the first exposure date onward.

Strong signals:
- `w3wp.exe` starting `vbc.exe` (the VB compiler), often in pairs. Normal ASP.NET
  also does this once per VB.NET page on first request or after a change, with a
  command line pointing into `Temporary ASP.NET Files`. It is strong when the site
  has no VB.NET pages (the host check tells you); otherwise compare it with deploy
  times.
- `NEMESIIS` or `__NEM_` anywhere in the `w3wp.exe` process tree, or the markers of later
  variants: `KH-END` (with output files `kh_of<id>` / `kh_ef<id>`), `ENDNMSS`, `NMSXMARK`.
- Commands that read the ASP.NET machine keys: `findstr` for `machineKey` in the .NET
  `Config` folders, `reg query` of `...\ASP.NET\4.0.30319.0\AutoGenKeys`, or
  `appcmd list config /section:system.web/machineKey`. Stolen keys work after patching:
  replace them (step 4).
- `w3wp.exe` starting `MSBuild.exe` or `notepad.exe` (how the Sorry and Weaxor ransomware
  were launched), or `MSBuild.exe` running `C:\ProgramData\DeviceHealth_<id>\project.xml`
  from a SYSTEM task (Sorry ransomware staging).
- The "NemesIIS Autohunt" worm: `w3wp.exe` starting `iis.exe` or `iisadmin.exe`, and SYSTEM
  tasks `WinDefUpd` and `WinDefUpdBoot`.
- Command output files named `o_` + 6 characters + `.txt`, or a `set /a` arithmetic
  check run by `cmd.exe` under `w3wp.exe`.
- New web shells named `_vti_` + 6 hex characters + `.aspx`.
- From our lab, not the sources: the same strings inside a compiled
  `App_Web_*.dll` under `Temporary ASP.NET Files`, where an injected page would
  be compiled.
- A scheduled task named `MicrosoftEdgeUpdateTask` followed by 4 hex characters.
  Real Edge tasks are named `MicrosoftEdgeUpdateTaskMachineCore` or `MicrosoftEdgeUpdateTaskMachineUA`,
  sometimes followed by a `{GUID}`; check who created it, and look for `MicrosoftEdgeUpdate.cmd` or `<8 hex>_svc.cmd`.
- `certutil` downloading `GodPotato-NET4.exe`, or a `GodPotato*` or `C:\Windows\Temp\gp.exe` file on the server.
- Files matching the hashes in `references/indicators.md`.

Leads (addresses change hands; confirm with other evidence):
- Traffic to the IP addresses or domains in `references/indicators.md`.

Supporting signals (legacy apps can do some of these legitimately; read the command line):
- `w3wp.exe` starting `cmd.exe`, `powershell.exe` or `whoami.exe`.
- Coinminers, NukeRAT, Invoke-ConPtyShell, Cygwin binaries on the host.
- An IIS module installed recently (`appcmd list modules`); the sources recommend
  reviewing modules for persistence.

Signs that an attacker kept the server after patching (check by hand; see
`references/indicators.md`): `defauIt.aspx` (capital I) in place of `default.aspx` under
`C:\Windows\WinSxS\...aspnet_webadmin...`; a `preStartInitList.web` in `Temporary ASP.NET
Files` naming an assembly the app does not ship; new hidden local administrators (such as
`nmsadm` or `svc_iis` + 6 hex); Defender exclusions nobody approved.

Exploit attempts are not compromise: thousands of addresses send them, and most fail.
Look for what the IIS worker did after a request, not for the request.

IIS logs record the URL, status and User-Agent, but never the request body, so
web logs alone rarely show the payload. If the user has no EDR, say the host is
"not checked" and recommend key rotation and an EDR sweep.

## 4. Remediate

1. Install the updates above and restart the server, as the updates require.
2. No update (Server 2012 / 2012 R2): take it off the internet or migrate the app.
3. If compromise is suspected, replace the ASP.NET machine keys: generate new
   keys (IIS Manager > Machine Key > Generate Keys, or Microsoft's
   `Generate-MachineKey` PowerShell function from its advisory), replace the
   `<machineKey>` values in `web.config`, and recycle the app pools. Stolen keys
   keep working after patching until they are replaced.
4. Treat a confirmed compromise as an incident: isolate the host, keep evidence,
   look for lateral movement from the IIS service account.

## Report

One row per host: URL, verdict and evidence, Windows/IIS version, patch status
(confirmed / not confirmed / no update exists), hunt result (signals found /
nothing found / not checked), and the next action. Lead with no-fix and
compromised hosts.
