# Monday Monitor — Wazuh Incident Investigation

**Analyst:** Daniel Kormi  
**Environment:** TryHackMe SOC Level 2 practice lab  
**Case date:** 29 April 2024 | 12:00–20:00 (dashboard time)  
**Endpoint:** Windows_SwiftSpend2 (10.10.205.57)  
**Outcome:** 7 of 7 challenge questions completed.

## Overview

I investigated suspicious activity on a financial workstation using Wazuh Discover and Windows Sysmon telemetry. The scenario suggested a ClickFix-related infection; the available evidence showed PowerShell download activity, an attempted scheduled-task persistence mechanism, account-management activity, a renamed credential tool, and attempted data exfiltration.

## Findings

| Investigation area | Evidence |
|---|---|
| Initial download | PowerShell referenced remote file `SwiftSpend_Financial_Expenses.xlsm` at `45.148.10.157`, saving it locally as `PhishingAttachment.xlsm`. |
| Persistence | Task name `ATOM`; daily schedule at 12:34. Task creation command observed at 14:12:43.386. |
| Registry-backed payload | Task referenced encoded registry content; decoded content was a test ping, not proof of remote control. |
| Account activity | PowerShell launched net.exe, which launched net1.exe under ATOMIC\\Administrator. Password-setting evidence appeared in parent-command-line telemetry; credential redacted. |
| Credential access | Observed executable `memotech.exe`, with original filename metadata `mimikatz.exe`. |
| Exfiltration | PowerShell command referenced Pastebin and contained the challenge flag; flag and API credential withheld from the public report. |

## Investigation approach

I scoped Discover to `wazuh-alerts-*`, the affected endpoint, and the case time window. I used Sysmon Event ID 1 to compare executable paths, parent processes, original filename metadata, and command-line evidence. I narrowed account-management activity to 14:00–14:30 and used keyword searches when restrictive event filters returned no records.

See [evidence notes](evidence.md) for the observed counts, fields, and limitations.

## ATT&CK mapping

| Technique | Evidence basis |
|---|---|
| T1059.001 PowerShell | PowerShell process creation |
| T1105 Ingress Tool Transfer | Observed external file download command |
| T1053.005 Scheduled Task | Task creation command and schedule |
| T1112 Modify Registry | Registry-backed content referenced in events |
| T1136.001 Local Account | Scenario and account-management evidence; creation success not independently verified |
| T1003 OS Credential Dumping | Renamed credential-tool metadata and challenge classification |
| T1567 Exfiltration Over Web Service | Pastebin-related outbound command; successful receipt not verified |

## Response recommendations

- Isolate the affected endpoint and preserve relevant telemetry.
- Investigate and remove unauthorized scheduled tasks and registry artifacts through approved change controls.
- Disable unauthorized accounts; reset affected credentials and review privileged group membership.
- Hunt other endpoints for matching file and process indicators.
- Review outbound connections and restrict unapproved paste services where appropriate.
- Improve audit coverage for account creation, scheduled tasks, process access and network connections.

## Limitations

This is a simulated training investigation, not a production incident. Process creation records document commands and execution attempts; they do not alone establish successful downloads, credential theft, persistence, or external receipt. The initial ClickFix delivery mechanism was scenario context, not independently established. No live credentials, hashes of credential material, executable payloads, or replayable attack commands are included.
