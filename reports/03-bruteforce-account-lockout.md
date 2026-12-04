# IR-2026-003 — Successful logon after repeated failures

> **LAB SIMULATION** — Activity generated in the detection lab on
> `vm-soclab-win01` by scripted `net use` attempts. All identifiers are lab
> values. No production, employer, or customer data is included.

| Field | Value |
|---|---|
| **Report ID** | IR-2026-003 |
| **Alert / rule** | R3 — 5 failed logons then a successful logon (EQL) |
| **Detection source** | Elastic Security 8.17, index `winlogbeat-*` |
| **Severity** | Medium → **High** |
| **Analyst** | Nguyen Anh Duc (Tier 1) |
| **Date** | 2026-12-06 |
| **Status** | Closed — escalated to Tier 2 |

---

## 1. Alert summary

R3 fired on `vm-soclab-win01` for account `labuser`: seven failed logons from
`127.0.0.1` over 36 seconds, followed by a successful network logon from the
same address. The success arrived **637.58 seconds** after the last failure —
not because the password was found quickly, but because the account was locked
out and auto-unlocked ten minutes later.

## 2. Initial alert

```
Rule:        SOCLAB R3 - 5x4625 then 4624 (EQL)
Severity:    Medium
Time:        2026-12-03 09:36:29Z
Entities:    host=vm-soclab-win01  user=labuser  src=127.0.0.1  logon_type=3
Description: Sequence by TargetUserName, maxspan 15m: 5 failed logons (4625)
             then a successful logon (4624, LogonType 3/10).
```

## 3. Evidence and queries

| # | Query | Purpose | Result |
|---|---|---|---|
| 1 | Q1 (4625 by user, 10m buckets) | size and source of the burst | 7 events, one account, one IP, `09:25:15.750Z` → `09:25:51.435Z` |
| 2 | Q3 / R3 sequence | success after failures | 1 × 4624 at `09:36:29.019Z`, LogonType 3 |
| 3 | Q2 (4104 keywords) | execution during the session | 0 matches in the window |
| 4 | Q4 (Run key) | persistence | 0 |
| 5 | Q6 (4698) | scheduled task | 0 |
| 6 | Sysmon 1 around logon | child processes | `rdpclip.exe`, `userinit.exe` only |

Sub-status of the failure events was `0xC000006A` (wrong password) with
`0xC000006D` at the parent level — genuine guessing, not a disabled or expired
account.

The decisive query:

```kql
let window = 15m;
let failures = SecurityEvent
    | where EventID == 4625
    | summarize Fails = count(), LastFail = max(TimeGenerated)
        by TargetUserName, IpAddress
    | where Fails >= 5;
SecurityEvent
| where EventID == 4624 and LogonType in (3, 10)
| join kind=inner failures on TargetUserName
| where TimeGenerated between (LastFail .. LastFail + window)
| where IpAddress == IpAddress1
```

## 4. Timeline

| Time (UTC) | Event | Source | Evidence |
|---|---|---|---|
| 09:25:15.750 | First 4625, `labuser`, `127.0.0.1`, `0xC000006A` | Security | Q1 |
| 09:25:15–09:25:51 | 6 further 4625, ~6 s apart | Security | Q1 |
| 09:25:52 | Account locked out by policy (10 invalid attempts) | Security 4740 | — |
| 09:36:24 | Automatic unlock (10-minute lockout duration) | Security | — |
| 09:36:29.019 | 4624 type 3, same account, same source | Security | Q3 |
| 09:36:29+ | No 4104, no 4698, no Run-key write in the following 30 min | multiple | Q2/Q4/Q6 |

**Gap from last failure to success: 637.58 s.** A separate clean run with the
lockout disabled produced the same handshake in **2.109 s** — the difference is
policy, not attacker speed.

## 5. Analysis

**Supported by the evidence**

- The account authenticated successfully from the same address that produced
  seven failures, 637 seconds after the last one.
- `0xC000006A` rules out an expired password or disabled account: this was
  wrong-password guessing.
- LogonType 3 (network) means SMB, not an interactive RDP session. The earlier
  version of R3 only accepted LogonType 10 and would have **missed this
  entirely** — see section 8.
- No execution or persistence followed within 30 minutes.

**Not supported by the evidence**

- Whether the password came from guessing or from a leaked list — identical
  telemetry.
- Whether the gap was attacker pacing or the lockout policy. The clean re-run
  proves it was the policy.

**Assessment**

Confirmed credential compromise: a successful logon after a failure burst is a
compromise until the account owner explains it. Impact is limited (lab host, no
follow-on activity) but access is not in doubt.

## 6. Decision and containment

| Option | Considered | Chosen | Rationale |
|---|---|---|---|
| Lock account | yes | **yes** | stops further guessing immediately |
| Revoke sessions | yes | **yes** | terminates the SMB session |
| Reset password | yes | **yes** | recommended to the owner |
| Isolate host | yes | no | no execution or persistence evidence |
| Block source IP | yes | no | `127.0.0.1` is the lab attacker; blocking breaks the exercise |

Actions within Tier 1 authority: account lock and session revocation in the lab
tenant. Host isolation was recommended, not executed.

## 7. Severity and escalation

| Factor | Assessment |
|---|---|
| Asset criticality | lab workstation, no business data |
| Data sensitivity | none |
| Attacker success | **confirmed** (4624 type 3) |
| Persistence | none observed |
| Lateral movement | none observed |
| Final severity | **High** |
| Escalation | Tier 2 — credential compromise, unknown initial vector |

Escalation trigger: confirmed attacker success. Volume alone (7 failures) would
have been Medium.

## 8. Detection improvement

Three changes came out of this investigation, all measured:

| Change | Before | After | Evidence |
|---|---|---|---|
| R3 success leg | `LogonType == 10` only | `LogonType in (3, 10)`, grouped by user **and** source IP | 0 → 4 sequences on the same campaign |
| R1 volume rule | 2 alerts (single run) | 20 alerts across 8 incidents (2–3 per incident) | threshold re-evaluates per bucket |
| R2 (related) | 48 alerts from 8 incidents | 14 with threshold 3/5m per host | alert fatigue |

The LogonType lesson is the one worth keeping: **excluding network logons from
the success leg hides SMB brute force, which is the most common form in a
Windows estate.** The rule looked correct and never fired for the scenario it
was written for.

Open improvement: R1 still produces 2–3 alerts per incident. A per-account
suppression window of 10 minutes would collapse them without touching the
query.

---

## Appendix

- Traces: `campaign-2026-12-05/trace/R3-*.md` (4 files, each with ±5 min window)
- Screenshots: `screenshots/10-s1-01-overview.png` … `05-investigation.png`
- Rule export: `W1-03/r3-final.json` (name + description + suppression)
- Related: IR-2026-001 (Office child process), IR-2026-002 (PowerShell → task)
