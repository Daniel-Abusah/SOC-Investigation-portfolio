# Evidence notes

| Reference | Observation |
|---|---|
| E01 | Initial endpoint and PowerShell process filter returned 48 hits. Adding an HTTP keyword reduced the displayed candidates to four events. |
| E02 | A localhost download and a Pastebin-related command were separate from the external download. The external download used the remote workbook name and a different local filename. |
| E03 | Sysmon process creation records for schtasks.exe showed the task name ATOM and daily schedule 12:34. A record at 14:12:43.386 displayed the creation command. |
| E04 | Parent-command-line evidence showed registry-backed encoded content. A harmless ping was recovered through offline text decoding. |
| E05 | Event ID 4720 returned no results. Process creation searches for account-management utilities returned 16 hits; the 14:00–14:30 window contained 14. A broader keyword search returned 18 and disclosed password-setting activity; password omitted. |
| E06 | The credential-dumping MITRE and LSASS process-access queries returned no results. A general process-creation search returned 360 events. Comparing image and originalFileName revealed memotech.exe versus mimikatz.exe. |
| E07 | A previously reviewed PowerShell event contained the challenge flag in data intended for Pastebin; flag and API key omitted. |

## Evidence handling

Screenshots were reviewed during the exercise. This public-ready evidence summary avoids sharing raw screenshots because some contain plaintext credentials, credential material, or executable attack commands. Counts refer to the dashboard searches, not necessarily unique actions. Event absence is a telemetry limitation, not proof of absence.
