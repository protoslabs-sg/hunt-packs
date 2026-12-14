# Protos Labs hunt packs

Free, defensive packages for newly exploited vulnerabilities. Each pack helps a
defender answer four questions without any commercial tool: which of our systems
run the affected technology, are they patched, were any compromised, and what do
we do now.

| Pack | Covers | Status | Last verified |
|---|---|---|---|
| [nemesiis](nemesiis/) | CVE-2026-142748 (NemesIIS), CVE-2026-105519: IIS / classic ASP.NET | Verified | 2026-12-13 |

## What is in a pack

| Path | What it is |
|---|---|
| `README.md` | How to use the pack, and how we validated it |
| `SKILL.md` | The method as an agent skill. Copy the pack folder into any agent that loads `SKILL.md` skills |
| `scripts/` | Standalone checks: Python standard library for remote checks, Windows PowerShell 5.1 for checks run on the host |
| `references/` | Confirmed facts, updates and host indicators, each with a source |
| `detections/` | Hunting rules built from `references/`: Sigma, KQL and Splunk SPL, where the pack has them |
| `tests/` | Synthetic lab: mock servers for each real-world case, asserting the check's verdict |

## Rules every pack follows

- **Safe checks only.** Each check sends ordinary requests a browser would send.
  No exploit payloads, no login attempts, no state changes.
- **Honest verdicts.** A remote check never claims a system is patched or safe.
  Uncertain cases are reported as uncertain.
- **Sourced facts.** Every fact in `references/` links to a vendor or researcher
  source and carries the date it was checked. Unconfirmed claims are left out.
- **Tested before release.** Synthetic tests cover every verdict, and each check
  is run against real servers before release.

Only use these tools on systems you own or are authorised to test.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
