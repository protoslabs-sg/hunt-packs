# NemesIIS / CVE-2026-105519 facts and indicators

Checked against the sources below on 2026-12-13. Anything not listed here was
not confirmed and is deliberately left out.

## Vulnerabilities

| | CVE-2026-142748 (NemesIIS) | CVE-2026-105519 |
|---|---|---|
| What | Pre-authentication remote code execution in ASP.NET on .NET Framework (code injection in the runtime compilation pipeline, CWE-94) | Crafted cookieless path and query sequences bypass application access restrictions (CWE-41); can lead to code execution in some configurations |
| Score | CVSS 3.1 9.8 (Microsoft) | CVSS 3.1 8.1 |
| Fixed | December 8 2026 security updates | December 10 2026 out-of-band update |
| CISA KEV | Added December 9 2026; known ransomware use | Added December 10 2026 |
| Affected .NET | 3.5 and 4.6.2 to 4.8.1 | |
| Not affected | .NET Core and .NET 5+ | |
| No update listed | Windows Server 2012 and 2012 R2 | |

## Updates (from Microsoft's table)

- Server 2025, .NET 3.5 and 4.8.1: KB5137282
- Server 2022, .NET 3.5 and 4.8.1: KB5137284
- Server 2022, .NET 3.5 and 4.8: KB5137287
- Server 2019, .NET 3.5 and 4.8: KB5137289 (TrustedSec)
- Server 2019, .NET 3.5 and 4.6.2 to 4.7.2: KB5137290 (TrustedSec)
- Server 2016, .NET 4.8: KB5137295 (TrustedSec)
- Server 2016, .NET 3.5 and 4.6.2 to 4.7.2: KB5134786 (TrustedSec)
- CVE-2026-105519, Server 2025: KB5143580
- Every other OS / .NET combination: Microsoft Security Update Guide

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
| ASP.NET machine keys read or exfiltrated | n/a | Rotate keys if compromise is suspected |

## Network indicators and hashes (Huntress, updated 2026-12-12)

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
- Microsoft Security blog, 2026-12-11: https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- KB5143580: https://support.microsoft.com/help/5143580
- Huntress: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- TrustedSec: https://trustedsec.com/blog/nemesiis-detection-and-response
- GodPotato: https://github.com/BeichenDream/GodPotato
