# soc-investigation-reports-lab

Three Tier 1 investigation reports and the template they came from. Every alert
in these reports was produced by a rule in my detection lab, and every timeline
was built from exported events — not retyped from memory.

> **Lab simulation / dataset.** Reports 02 and 03 come from attacks I ran on
> `vm-soclab-win01`. Report 01 joins two public datasets (EVTX capture 2020,
> sign-in sample 2025) and says so in its first paragraph.

## Problem

Most entry-level investigation write-ups show a screenshot of an alert and call
it a report. They do not show the query that confirmed the finding, the numbers
that drove the containment decision, or the moment the analyst decided *not* to
isolate. A reader cannot tell whether the analyst judged the situation or just
copied the alert text.

I wanted three reports where the evidence, the decision and the escalation
trigger are all visible — including one where the investigation found a bug in
my own rule.

## What I built

| Report | Scenario | Severity | Evidence source |
|---|---|---|---|
| [03](reports/03-bruteforce-account-lockout.md) | Brute force → successful logon | High | own lab, 4625/4624 |
| [02](reports/02-powershell-to-scheduled-task.md) | PowerShell download cradle → scheduled task as SYSTEM | High | own lab, 4104 + 4698 + Sysmon 1 |
| [01](reports/01-office-to-cloud-signin.md) | Office child process → anomalous cloud sign-in | High | public datasets (EVTX + sign-in), two separate segments |
| [00](reports/00-template.md) | Template used for all three | — | — |

Each report follows the same eight sections: summary, initial alert, evidence
and queries, timeline, analysis (supported / not supported), decision and
containment, severity and escalation, detection improvement.

## How I tested it

The reports were written from the same material a real analyst would have:

- **10 alert traces**, each with a ±5 minute event window exported and turned
  into a timeline with `timeline.py` (44 to 1,000 events per window).
- Every number in a report is a measurement, not an estimate: 637.58 s lockout
  delay, 2.109 s clean logon gap, 5,654 events in the campaign, 68 alerts before
  tuning, 14 after.
- Every rule referenced exists and is exported as `.ndjson` in the detection
  repo, so a reader can diff the description against the logic.

Validation standard used here: a report is finished when the timeline can be
rebuilt from the appendix alone.

## What happened

- **Report 03** found a design bug: R3's success leg only accepted RDP
  (`LogonType 10`), so SMB brute force — the most common form — would never
  alert. Fixed to `in (3,10)`, grouped by user and source IP.
- **Report 02** showed alert fatigue in numbers: R2 fired 48 times for 8
  incidents. Retuned to a threshold of 3 blocks per host per 5 minutes → 14
  alerts on the same data.
- **Report 01** exposed the cost of datasets: two sources from different years
  cannot share a timeline. The report keeps them as labelled segments instead
  of inventing an order.
- One honest gap remains: **MTTD is not measured**. There is no monitoring
  clock in the lab, only event timestamps.

## What I can do for you

- Write a Tier 1 report another analyst can act on without asking me questions.
- Build a timeline from raw events and name the gap that matters (637.58 s, not
  "about ten minutes").
- Decide containment from evidence, and state what the evidence does *not*
  support.
- Turn a finding back into a detection change, with before/after numbers.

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

- Three reports, all lab. No production caseload.
- Report 01 is dataset-based in both segments; it is evidence of method, not of
  a live intrusion.
- MTTD/MTTR are not measured (no ticketing system in the lab).
- Names, hosts and IPs are lab values; nothing from any employer is included.
