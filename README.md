# soc-investigation-reports-lab

Three Tier 1 investigation reports built from exported Elastic 8.17 lab events,
plus the 8-section template behind them. Every timeline comes from exported
records rather than memory.

> **Lab simulation / dataset.** Reports 02 and 03 use attacks run on
> `vm-soclab-win01`. Report 01 pairs two public datasets (EVTX capture from 2020
> and a sign-in sample from 2025) and separates them into distinct segments.

## Reports in this repo

| Report | Scenario | Severity | Evidence source |
|---|---|---|---|
| [03](reports/03-bruteforce-account-lockout.md) | Brute force -> successful logon | High | own lab, 4625/4624 |
| [02](reports/02-powershell-to-scheduled-task.md) | PowerShell download cradle -> scheduled task as SYSTEM | High | own lab, 4104 + 4698 + Sysmon 1 |
| [01](reports/01-office-to-cloud-signin.md) | Office child process -> anomalous cloud sign-in | High | public datasets (EVTX + sign-in), two separate segments |
| [00](reports/00-template.md) | Template used for all three | n/a | n/a |

Each report uses eight sections: summary, initial alert, evidence and queries,
timeline, analysis (supported vs. not supported), decision and containment,
severity and escalation, and detection improvement.

## Scope and intent

Entry-level investigation write-ups often stop at one alert screenshot. Here I
kept the queries, event counts, containment reasoning, and the places where an
investigation uncovered a bug in my own rule.

## How the reports were built

- **10 alert traces**, each with a ±5 minute event window converted into a
  timeline with `timeline.py` (44 to 1,000 events per window).
- Measured counts throughout: `637.58 s` lockout delay, `2.109 s` clean logon
  gap, `5,654` campaign events, `68` alerts before tuning, and `14` after.
- Each referenced rule exists as an `.ndjson` export in `soc-detection-lab`, so
  the write-up can be checked directly against the rule JSON.

A report was treated as complete when its timeline could be reconstructed from
the appendix alone.

## Findings from writing them

- **Report 03** caught a bug in R3: the success leg only allowed RDP
  (`LogonType 10`), missing SMB brute force. Updated to `in (3,10)` grouped by
  user and source IP.
- **Report 02** quantified R2 alert volume: `48` alerts across `8` incidents
  dropped to `14` after switching to a threshold of 3 blocks per host in 5
  minutes.
- **Report 01** kept two datasets from different years as separate labeled
  segments instead of fabricating a shared timeline.
- **Open gap:** MTTD is not measured because the lab has no monitoring clock,
  only event timestamps.

## Repository layout

```
reports/
  00-template.md
  01-office-to-cloud-signin.md
  02-powershell-to-scheduled-task.md
  03-bruteforce-account-lockout.md
screenshots/        (source: detection lab, referenced in each appendix)
portfolio-summary.md
```

## Limitations

- Three lab reports only; no production caseload.
- Both segments of Report 01 rely on public datasets rather than a live
  intrusion.
- MTTD and MTTR are not measured (no ticketing system in the lab).
- All names, hosts, and IPs are lab values with no employer data.
