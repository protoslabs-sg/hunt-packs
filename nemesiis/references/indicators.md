# NemesIIS / CVE-2026-105519 facts and indicators

Checked against the sources below on 2026-12-12. Anything not listed here was
not confirmed and is deliberately left out.

## Vulnerabilities

| | CVE-2026-142748 (NemesIIS) | CVE-2026-105519 |
|---|---|---|
| What | Pre-authentication remote code execution in ASP.NET on .NET Framework (code injection in the runtime compilation pipeline) | Crafted cookieless path and query sequences bypass application access restrictions |
| Score | CVSS 3.1 9.8 (Microsoft) | see MSRC |
| Fixed | December 8 2026 security updates | December 10 2026 out-of-band update |
| Not affected | .NET Core and .NET 5+ | |
| No update listed | Windows Server 2012 and 2012 R2 | |

## Updates (from Microsoft's table)

- Server 2025, .NET 3.5 and 4.8.1: KB5137282
- Server 2022, .NET 3.5 and 4.8.1: KB5137284
- Server 2022, .NET 3.5 and 4.8: KB5137287
- CVE-2026-105519, Server 2025: KB5143580
- Every other OS / .NET combination: Microsoft Security Update Guide

## Behaviour on a compromised host

| Indicator | Strength | Note |
|---|---|---|
| `w3wp.exe` starts `vbc.exe`, often in pairs | strong | The exploit compiles injected VB code |
| `NEMESIIS` or `__NEM_` in the `w3wp.exe` process tree | strong | Seen in some payloads, not all |
| Scheduled task `MicrosoftEdgeUpdateTask` + 4 hex chars | strong | Persistence; legitimate Edge tasks are `MicrosoftEdgeUpdateTaskMachineCore` / `...MachineUA`, sometimes with a GUID |
| `w3wp.exe` starts `cmd.exe`, `powershell.exe`, `whoami.exe` | medium | Some legacy apps shell out; read the command line |
| `certutil` fetching `GodPotato-NET4.exe` | strong | Privilege escalation from the app pool identity; a `GodPotato*` file on the server is what that download leaves |
| GodPotato, coinminers, NukeRAT, Invoke-ConPtyShell, Cygwin | medium | Post-exploitation tooling reported by Huntress |
| ASP.NET machine keys read or exfiltrated | n/a | Rotate keys if compromise is suspected |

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

## Remote checks

There is no official safe remote check for patched vs unpatched. Microsoft
points to Defender Vulnerability Management or update-management tools. Public
"scanners" that send VB code are exploitation, not detection.

## Sources

- Microsoft Security Update Guide: https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748
- Microsoft Security blog, 2026-12-11: https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- KB5143580: https://support.microsoft.com/help/5143580
- Huntress: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- TrustedSec: https://trustedsec.com/blog/nemesiis-detection-and-response
