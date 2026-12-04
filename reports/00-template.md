# Investigation Report — Template (Tier 1)

> **LAB SIMULATION** — This report describes activity generated in a controlled
> lab. No production, employer, or customer data is included.

| Field | Value |
|---|---|
| **Report ID** | IR-YYYY-NNN |
| **Alert / rule** | R? — name |
| **Detection source** | Sentinel / Elastic / dataset |
| **Severity (initial → final)** | Medium → ? |
| **Analyst** | Nguyen Anh Duc (Tier 1) |
| **Date / shift** | YYYY-MM-DD |
| **Status** | Open / Contained / Closed / Escalated |

---

## 1. Alert summary

Three sentences maximum, written so a shift lead can decide whether to read on:
what fired, on which asset, and what the analyst currently believes.

> Example: *R3 fired on WIN-LAB01 for account `labuser`. Five failed logons were
> followed by a successful RDP logon from the same address. The session then
> created a scheduled task.*

## 2. Initial alert

Paste the alert as received (rule name, severity, entity list, timestamp).
Do not summarise yet — the raw alert is the evidence.

```
Rule:        ...
Severity:    ...
Time:        ...
Entities:    host=..., user=..., ip=...
Description: ...
```

## 3. Evidence and queries

| # | Query | Purpose | Result |
|---|---|---|---|
| 1 | Q1 | confirm failure burst | 7 events, 1 account, 1 IP |
| 2 | Q3 | detect success after failures | 1 event, LogonType 10 |
| 3 | Q6 | check persistence | 1 task created |
| 4 | Q7/Q2 | check execution chain | none |

Include the exact query text (or a link to the saved query) and the row count.
"Looked at logs" is not evidence; a query with a result count is.

## 4. Timeline

| Time (UTC) | Event | Source | Evidence |
|---|---|---|---|
| 10:02:11 | 4625 ×5 for `labuser` from 10.0.0.5 | Security 4625 | Q1 |
| 10:07:44 | 4624 type 10 for `labuser` from 10.0.0.5 | Security 4624 | Q3 |
| 10:09:02 | `powershell.exe -enc ...` spawned | Sysmon 1 | Q7 |
| 10:09:30 | Scheduled task `Updater` created | Security 4698 | Q6 |

The timeline is the deliverable a Tier 2 analyst reads first. Every row must map
to an event ID and a query.

## 5. Analysis

What the evidence supports, and — separately — what it does not.

- **Supported:** the account authenticated successfully after repeated failures.
- **Not supported:** that the password was guessed rather than reused from a
  leaked credential store. Both look identical in 4624/4625.

State uncertainty explicitly. A confident wrong conclusion is worse than a
hedged correct one.

## 6. Decision and containment

| Option | Considered | Chosen | Rationale |
|---|---|---|---|
| Lock account | yes | yes | success after failures = credential compromise until proven otherwise |
| Revoke sessions | yes | yes | stops token reuse |
| Isolate host | yes | no | no execution evidence at decision time |
| Block source IP | yes | no | internal address, would break the lab network |

Tier 1 authority limit: containment actions listed here are those a Tier 1
analyst may execute under lab policy. Anything beyond (host isolation in
production, firewall blocks) is an escalation recommendation, not an action.

## 7. Severity and escalation

| Factor | Assessment |
|---|---|
| Asset criticality | lab workstation — low |
| Data sensitivity | none |
| Attacker success | confirmed logon |
| Persistence | none observed |
| Final severity | **High** (successful unauthorised access) |
| Escalation | Tier 2, immediately |

Escalate when: attacker success is confirmed, persistence is found, or the
account has privileged access. Do not escalate on volume alone.

## 8. Detection improvement

One concrete change, with the gap it closes. Not a wish list.

> Example: *R1 groups by account only; Q1 shows the same IP hitting three
> accounts in 10 minutes. Add an IP-based threshold at 10 failures/10 min to
> catch spraying that stays under the per-account threshold.*

---

## Appendix

- Screenshots: `01-overview` … `05-investigation`
- Raw export: `evidence/<report-id>/`
- Related reports: IR-YYYY-NNN
