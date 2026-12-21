# NemesIIS and related IIS vulnerabilities: facts and indicators

Checked against the sources below on 2026-12-13, again on 2026-12-16 for reports
published since, and on 2026-12-21 for the two related Windows vulnerabilities. Anything not listed here was not confirmed, or does not help find a
compromised server, and is deliberately left out.

## Vulnerabilities

| | CVE-2026-142748 (NemesIIS) | CVE-2026-105519 | CVE-2026-145705 (IIS2Bleed) |
|---|---|---|---|
| What | Pre-authentication remote code execution in ASP.NET on .NET Framework (code injection in the runtime compilation pipeline, CWE-94) | Crafted cookieless path and query sequences bypass application access restrictions (CWE-41); can lead to code execution in some configurations | Out-of-bounds read in HTTP.sys on HTTP/2 and HTTP/3 range requests (CWE-125); leaks memory, including files up to 256 KB such as `web.config` |
| Score | CVSS 3.1 9.8 (Microsoft) | CVSS 3.1 8.1 | CVSS 3.1 7.5 (Microsoft); researchers rate the chain to code execution 9.8 |
| Component | .NET Framework | Windows (IIS) | Windows (HTTP.sys): any HTTP/2 or HTTP/3 listener, not only IIS |
| Needs | Classic ASP.NET | Forms authentication or URL-based authorization (Microsoft); CISA and CERT-EU say Forms authentication with configuration-based access rules | HTTP/2 or HTTP/3 on (HTTP/2 is on by default for HTTPS). Code execution needs machine keys fixed in `web.config`; auto-generated keys do not leak |
| Fixed | December 8 2026 .NET security updates | December 10 2026 out-of-band Windows update | December 8 2026 Windows update |
| CISA KEV | Added December 9 2026; known ransomware use | Added December 10 2026 | Added December 16 2026 |
| Exploited | Yes, widely | Yes (Microsoft); no actor or campaign published | Yes, per Microsoft from December 16; no details published |
| Affected .NET | 3.5 and 4.6.2 to 4.8.1 | | |
| Not affected | .NET Core and .NET 5+ | | HTTP/1.1-only listeners |
| No update listed | Windows Server 2012 and 2012 R2 | Windows Server 2012 and 2012 R2 | Windows Server 2016, 2012 and 2012 R2 (not listed is not the same as not affected; the researchers did not examine them) |

The three are separate fixes: the December 10 Windows update does not include the .NET
update, and each needs its own install (Microsoft). One restart after installing both
covers both; restarting IIS or recycling app pools is not enough. No source reports them
chained or used by the same campaign; Microsoft found CVE-2026-105519 while investigating
NemesIIS exploitation, and CERT-EU groups all three in one advisory.

## Updates (from Microsoft's table)

- Server 2025, .NET 3.5 and 4.8.1: KB5137282
- Server 2022, .NET 3.5 and 4.8.1: KB5137284
- Server 2022, .NET 3.5 and 4.8: KB5137287
- Server 2019, .NET 3.5 and 4.8: KB5137289 (TrustedSec)
- Server 2019, .NET 3.5 and 4.6.2 to 4.7.2: KB5137290 (TrustedSec)
- Server 2016, .NET 4.8: KB5137295 (TrustedSec)
- Server 2016, .NET 3.5 and 4.6.2 to 4.7.2: KB5134786 (TrustedSec)
- Every other OS / .NET combination: Microsoft Security Update Guide

Windows updates for CVE-2026-105519 and CVE-2026-145705 are cumulative, so any later
monthly Windows update also carries the fix: check the Windows build (`build.UBR`), not
the update number. First fixed builds (Microsoft):

| OS | CVE-2026-105519 | CVE-2026-145705 |
|---|---|---|
| Server 2025 | KB5143580, 26100.34034 | KB5134635, 26100.34029 |
| Server 2022 | KB5143584, 20348.6019 | KB5133464, 20348.6016 |
| Server 2019 | KB5143582, 17763.9625 | KB5134640, 17763.9623 |
| Server 2016 | KB5143581, 14393.9784 | not listed |

IIS2Bleed workaround until patched (CERT-EU, researchers): set `EnableHttp2Tls`,
`EnableHttp2Cleartext` and `EnableHttp3` to 0 (REG_DWORD) under
`HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters` and restart. It applies to the
whole server and breaks HTTP/2-only clients such as gRPC. Replace machine keys only after
patching: keys replaced on an unpatched server can be read again. Microsoft names no
configuration workaround for CVE-2026-105519, only network restrictions or a WAF.

## Behaviour on a compromised host

| Indicator | Strength | Note |
|---|---|---|
| `w3wp.exe` starts `vbc.exe`, often in pairs | strong | The exploit compiles injected VB code |
| `NEMESIIS` or `__NEM_` in the `w3wp.exe` process tree | strong | Seen in some payloads, not all. Huntress reports `NEMESIIS-RCE` and `NEMESIIS-CMD-BEGIN` / `-END`; TrustedSec lists `NEMESIIS-RCE` / `NEMESIIS-END` |
| Command output written to `o_` + 6 characters + `.txt`, and a `set /a` arithmetic canary | strong | How the payloads check and return command results (Huntress) |
| Web shells named `_vti_` + 6 hex characters + `.aspx` | strong | Planted after exploitation (Huntress) |
| Scheduled task `MicrosoftEdgeUpdateTask` + 4 hex chars | strong | Persistence, with `MicrosoftEdgeUpdate.cmd` or `<8 hex>_svc.cmd` scripts. Legitimate Edge tasks are `MicrosoftEdgeUpdateTaskMachineCore` / `...MachineUA`, which can end in a `{GUID}` (lab measurement below) |
| `w3wp.exe` starts `cmd.exe`, `powershell.exe`, `whoami.exe` | medium | Some legacy apps shell out; read the command line |
| `certutil` fetching `GodPotato-NET4.exe` | strong | Privilege escalation from the app pool identity. Downloaded from GitHub and saved as `C:\Windows\Temp\gp.exe` (Huntress); a `GodPotato*` or `gp.exe` file on the server is what that download leaves |
| GodPotato, coinminers, NukeRAT, Invoke-ConPtyShell, Cygwin | medium | Post-exploitation tooling reported by Huntress. NukeRAT (an open-source red-team C2 framework) was delivered from `kaquanhao.oss-cn-hongkong.aliyuncs.com` |
| A recently installed IIS module | check | Huntress and TrustedSec recommend reviewing IIS modules for persistence; not reported as a NemesIIS technique |
| Commands that read the machine keys: `findstr` for `machineKey` in the .NET `Config` folders, `reg query` of `HKLM\SOFTWARE\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys`, `appcmd list config /section:system.web/machineKey` | strong | The most common step after the first commands (Rapid7, Zscaler, Sophos, Kaseya). Rapid7 found the full auto-generated key in the `o_` output file. Stolen keys keep working after patching, so rotate them |
| Markers `KH-END`, `ENDNMSS`, `NMSXMARK` in the `w3wp.exe` process tree | strong | Payload variants that do not print `NEMESIIS`. `KH-END` comes with output files `%TEMP%\kh_of<id>` and `kh_ef<id>` (Field Effect); `ENDNMSS` and `NMSXMARK` (Kaseya) |
| `w3wp.exe` starts `MSBuild.exe` or `notepad.exe` | strong | How the ransomware payloads are launched: MSBuild for the Sorry encryptor, which Unit 42 says has no legitimate use under the IIS worker, and a Notepad with no arguments hosting the Weaxor payload (Field Effect) |
| `MSBuild.exe` running `C:\ProgramData\DeviceHealth_<10 hex>\project.xml` as SYSTEM, from a task under `\Microsoft\Windows\DeviceHealth\` | strong | Sorry ransomware staging; `task.xml`, `payload.dat` and a `C:\ProgramData\DeviceHealth_marker_<id>.txt` file sit beside it, and encrypted files end in `.sorry` (Huntress, Unit 42, Field Effect) |
| `w3wp.exe` downloads and starts `iis.exe`, `iisadmin.exe` or `iisadmin.exe.exe`; SYSTEM tasks `WinDefUpd` (every 30 minutes) and `WinDefUpdBoot` (at logon) | strong | The self-spreading "NemesIIS Autohunt" worm. Its loader also tries to add Defender exclusions and scans for other IIS servers (Microsoft; ESET, via Field Effect). Microsoft says the loader names are not exhaustive |
| `default.aspx` under `C:\Windows\WinSxS\...aspnet_webadmin...` renamed to `defauIt.aspx` (capital I) | check | An attacker closing the hole behind them to keep the server (Unit 42) |
| `preStartInitList.web` in `Temporary ASP.NET Files` naming an assembly the application does not ship | check | Loads attacker code on every app pool start, with no task, service or Run key (Unit 42). ASP.NET also writes this file for applications with start-up code, so compare it with the application's `bin` folder |
| A new hidden local administrator, such as `nmsadm` or `svc_iis` + 6 hex characters, with RDP or WinRM turned on | check | Unit 42 (`nmsadm`), Acronis and Field Effect (`svc_iis`) |

## Related vulnerabilities: no IOCs, what to look for

No IP addresses, domains or hashes have been published for CVE-2026-105519 or
CVE-2026-145705; those in Microsoft's and other reports are NemesIIS indicators. After
either, an attacker does what "Behaviour on a compromised host" describes, so the same
hunt applies.

| Indicator | Strength | Note |
|---|---|---|
| IIS log: cookieless markers `(X(` (also `(S(`, `(A(`, `(F(` on sites that never use cookieless sessions), `/..?`, `%2e%2e`, or `WebResource.axd`, in `cs-uri-stem` or `cs-uri-query` | check | CVE-2026-105519 attempts. Microsoft's own pattern; it says `WebResource.axd` matches only one exploit shape |
| IIS log: status 200 on a protected path with no user (`cs-username` = `-`), or a 302/401/403 then a 200 on a variant of the same path from the same client | check | What a working CVE-2026-105519 bypass looks like (Sherlock Forensics, Equixly). Microsoft says it leaves no evidence on disk |
| IIS log: 404s on 8.3 short names (`~` in the path, such as `WEB~1.CON`) followed by 206 responses to the same client | check | IIS2Bleed reading `web.config`. Short-name 404s alone also come from ordinary scanners (iis2bleed.com, Kudelski) |
| Bugchecks `0x3B` or `0x12E` (INVALID_MDL_RANGE), repeated | check | IIS2Bleed crashing HTTP.sys (iis2bleed.com, Talos). No event log or HTTPERR entry is documented |


Published by Huntress from NemesIIS intrusions. Addresses change hands quickly; treat them as leads, not proof.

| Indicator | Type | Context |
|---|---|---|
| 129.226.91.205 | IP | PowerShell reverse shell on a domain controller (port 8081) |
| 38.102.85.181 | IP | Invoke-ConPtyShell activity |
| 45.39.198.18 | IP | Source of the `install.ps1` loader |
| c05.45-39-198-18.sslip.io | Domain | C2 hostname associated with `install.ps1` |
| 198.211.104.54 | IP | Ransomware beacon (`GET /favicon.ico`, `Host: google.com`) |
| 149.104.111.71 | IP | Serves `nw.exe` |
| 149.56.17.168 | IP | Serves `Administrator_svc.ps1`, `EfsRuntime.cs.gz`, `recovery-stage.ps1` (port 8384) |
| 132.243.175.158 | IP | Serves `FinalNimAgent.exe` (port 8008) |
| 134.255.225.217 | IP | Serves `tesst.json`, `netsrv.exe` (port 8082) |
| 180.71.194.241 | IP | Serves batch script `s` (port 4999) |
| 38.242.137.130 | IP | Serves `netsrv.exe` (port 7000) |
| 59.96.60.100 | IP | Serves batch script `f` (port 6767) |
| kaquanhao.oss-cn-hongkong.aliyuncs.com | Domain | NukeRAT delivery |
| 1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0 | SHA-256 | `recovery-stage.ps1` |
| 1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96 | SHA-256 | `Administrator_svc.ps1` |
| 3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb | SHA-256 | Batch script `f` (installs the netsrv miner) |
| 5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257 | SHA-256 | File hosted on the NukeRAT delivery host |
| 904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9 | SHA-256 | `EfsRuntime.cs.gz` (system profiler source) |
| 90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64 | SHA-256 | `Invoke-ConPtyShell.ps1` |
| 92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd | SHA-256 | Script `x` (downloads `nw.exe`) |
| 99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820 | SHA-256 | Older ASPX web shell |
| 9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b | SHA-256 | `agent-windows-stable` Rust miner dropper |
| a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0 | SHA-256 | `svchost` malware (Rust Stratum relay) |
| 7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe | SHA-256 | `FinalNimAgent.exe` |
| 0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3 | SHA-256 | `tesst.json` (miner config) |
| 30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2 | SHA-256 | `netsrv.exe` (from 134.255.225.217) |
| 29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa | SHA-256 | `netsrv.exe` (from 38.242.137.130) |
| 651c19579d6448c72974c71e595fd5053e633a4fbd2cf03d8f6eb1814c51cc08 | SHA-256 | Ransomware `payload.dat` |
| f0b037e52231c4e83a0eedac7662ff5dd968239dd24732b560eaecc45f0cc4bd | SHA-256 | Ransomware `project.xml` |
| 79b3b8b1760bb33a4040d6c4c7d23937492cc8805c0ed0d65bd0e942ebfe633d | SHA-256 | Decrypted ransomware DLL |

## More network indicators and hashes (checked 2026-12-16)

Only attacker-owned hosts named by two sources, and the worm infrastructure Microsoft published.
Left out on purpose: the thousands of addresses that only sent exploit attempts, shared services
(Cloudflare tunnels and Workers, file-sharing sites, mining pools, GitHub), and hashes of generic
tools such as XMRig and Cobalt Strike, which are rebuilt often.

| Indicator | Type | Context |
|---|---|---|
| i.jiancai008.com | Domain | Autohunt worm: loader downloads `/sys/iis.exe` and `/sys/sihosts.exe` (Microsoft, ESET) |
| site.jiancai008.com | Domain | Autohunt worm: loader check-in on port 88, `/post.php` (Microsoft) |
| i.zhzy999.net | Domain | Autohunt worm: alternate loader source `/sys/iis.exe` (Microsoft, ESET) |
| x.trustx.cc | Domain | Autohunt worm: loader source, and infection reports to `/iispost.php` with User-Agent `autohunt/1.0` (Microsoft, ESET) |
| i.vietnam852.com | Domain | Autohunt worm: related `/iis.exe` download on ports 80 and 88 (Microsoft) |
| 103.169.206.73 | IP | Autohunt worm: hosts `i.jiancai008.com` (Microsoft) |
| 177.104.169.18 | IP | Autohunt worm: reporting address for `site.jiancai008.com` and `x.trustx.cc` (Microsoft) |
| 38.33.137.165 | IP | Cobalt Strike: PowerShell stager `/Wmdrb` on port 30858, beacon C2 on port 21053 (Rapid7, Zscaler) |
| 2.57.122.129 | IP | Coin miner: `.hta` and `p.ps1` delivery on port 9099, pool on port 8080 (watchTowr, Kaseya) |
| 149.104.111.81 | IP | Loader and `nw2.exe` payload host (Kaseya, Arctic Wolf) |
| 45.248.9.172 | IP | Serves `/image/tools/cve.exe` on port 8518, saved as `svc.exe` (Kaseya, Field Effect) |
| 3915ffe2f8f9bf922b3c2932bc36567d3502eb3d4ea39c6227ebb178715e5647 | SHA-256 | Autohunt loader `iis.exe` / `iisadmin.exe.exe` (Microsoft) |
| 9a58148e4e1c76300bfb963558d0c8a66bee0a7f8a724ec91b6b3b05c0081b83 | SHA-256 | Autohunt loader (Microsoft) |
| 02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41 | SHA-256 | Autohunt worm (Microsoft) |
| 31ded54b265bfca16fcf092de87066e39c57c492a80ad967b5d4cc21998c7ac3 | SHA-256 | Autohunt worm (Microsoft) |

## Lab measurements (Protos Labs, 2026-12-12)

Our own observations on Windows Server 2022, IIS 10, .NET Framework 4.8, with Sysmon.
Not from the sources below.

- A normal page compile makes `w3wp.exe` start `csc.exe` or `vbc.exe` with
  `/noconfig @"...\Temporary ASP.NET Files\...\<random>.cmdline"`, running as
  `IIS APPPOOL\<pool>`; the compiler starts `cvtres.exe` and `conhost.exe`.
- It happens on a page's first request and after the page changes, not on a
  plain app pool recycle.
- Compiler source and `.cmdline` files are deleted after the compile; the
  compiled `App_Web_*.dll` stays. Method names in it are stored as plain text and
  string literals as UTF-16, so search both.

Added 2026-12-14, same server, with Microsoft Defender Antivirus on (no Defender for Endpoint):

- The real Edge update tasks are named `MicrosoftEdgeUpdateTaskMachineCore{<GUID>}` and
  `MicrosoftEdgeUpdateTaskMachineUA{<GUID>}`. Neither matches `MicrosoftEdgeUpdateTask` + 4 hex.
- Defender Antivirus blocked two stand-ins before they ran: `cmd.exe` under `w3wp.exe` echoing
  `NEMESIIS-CMD-BEGIN` (`Trojan:Win32/SuspWebShellz.D!MTB`), and `certutil -urlcache` fetching a
  file named `GodPotato-NET4.exe` (`Trojan:Win32/Ceprolad.A`). Sysmon recorded no process for
  either; Security 4688 recorded both, with their command lines.

## Remote checks

There is no official safe remote check for patched vs unpatched. Microsoft
points to Defender Vulnerability Management or update-management tools. Public
"scanners" that send VB code are exploitation, not detection.

## Sources

- Microsoft Security Update Guide: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
- NVD: https://nvd.nist.gov/vuln/detail/CVE-2026-142748
- CISA Known Exploited Vulnerabilities catalog: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Microsoft Security blog, 2026-12-11, updated 2026-12-15: https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- KB5143580: https://support.microsoft.com/help/5143580
- Huntress (updated 2026-12-15): https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- TrustedSec: https://trustedsec.com/blog/nemesiis-detection-and-response
- GodPotato: https://github.com/BeichenDream/GodPotato
- MSRC customer guidance for CVE-2026-105519, 2026-12-10 (revised 2026-12-12): https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519
- Microsoft Security Update Guide, CVE-2026-145705 (revised 2026-12-16): https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705
- KB5143580, KB5143584, KB5143582, KB5143581, KB5133464, KB5134640, KB5134635: https://support.microsoft.com/help/<number>
- CERT-EU advisory 2026-024: https://www.cert.europa.eu/publications/security-advisories/2026-024/
- iis2bleed.com (the researchers): https://iis2bleed.com
- Kudelski Security: https://kudelskisecurity.com/research/iis2bleed
- Talos: https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/
- Equixly, 2026-12-11: https://equixly.com/blog/2026/12/11/cve-2026-105519-an-iis-path-trick-that-walks-past-asp-net-access-rules/
- Sherlock Forensics: https://www.sherlockforensics.com/blog/cve-2026-105519-iis-forms-authentication-bypass-forensics.html
- Rapid7 (updated 2026-12-11): https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/
- Zscaler, 2026-12-09: https://www.zscaler.com/blogs/security-research/cve-2026-142748-pre-authentication-remote-code-execution-iis-and-asp-net
- Kaseya (updated 2026-12-11): https://www.kaseya.com/blog/nemes-iis-cve-2026-142748-active-exploitation-of-iis-servers-running-asp-net/
- Sophos (updated 2026-12-14): https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys
- watchTowr, 2026-12-12: https://watchtowr.com/intelligence/active-exploitation-insights-from-nemesiis-cve-2026-142748/
- Arctic Wolf (updated 2026-12-11): https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/
- Field Effect (updated 2026-12-15; also the source here for ESET's worm analysis): https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748
- Unit 42 (updated 2026-12-14): https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
- Acronis (updated 2026-12-11): https://www.acronis.com/en/blog/posts/critical-nemesiis-vulnerability-in-iis-and-aspnet-what-you-need-to-know/
