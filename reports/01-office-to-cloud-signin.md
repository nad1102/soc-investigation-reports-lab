# IR-2026-001 — Office child process, then anomalous cloud sign-in

> **LAB SIMULATION / DATASET** — This report joins two **public datasets**:
> an EVTX capture of an Office DLL-sideloading case (2020) and a sign-in sample
> (2025–2026). They are not one continuous intrusion and their timestamps are
> not comparable. Each segment is labelled with its source, and the report does
> not invent a single timeline across them.

| Field | Value |
|---|---|
| **Report ID** | IR-2026-001 |
| **Alerts / rules** | R5 — Office spawning a shell (query, high); R4 — new country for user (New Terms, medium) |
| **Detection source** | Elastic Security 8.17 — indexes `evtx-*`, `otrf-*`, `signin-public-*`, `fixture-signin-*` |
| **Severity** | Medium → **High** |
| **Analyst** | Nguyen Anh Duc (Tier 1) |
| **Date** | 2026-12-06 |
| **Status** | Closed — escalated to Tier 2 |

---

## 1. Alert summary

Segment A: `WINWORD.EXE` spawned `rundll32.exe` and then
`cmd.exe /c ping 127.0.0.1 && del wwlib.dll` on host `MSEDGEWIN10` — a
DLL-sideloading pattern where the attacker copies the Office binary into
`AppData\Roaming`, loads a malicious `wwlib.dll`, and deletes it after use.

Segment B: five public sign-in events show three failures (`50074`, MFA
required) followed by two successes within two minutes; the New Terms rule
flagged a country the user had never signed in from.

The two segments answer different questions — host execution and cloud access —
and are read together because that is the shape of a credential-to-endpoint
chain.

## 2. Initial alert

```
Rule:        SOCLAB R5 - Office child shell
Severity:    High
Time:        dataset timestamp 2020-10-17T11:43Z (host MSEDGEWIN10)
Query:       winlog.event_id:"1" and winlog.event_data.ParentImage:(*winword.exe
             or *excel.exe) and winlog.event_data.Image:(*cmd.exe or *powershell.exe
             or *rundll32.exe or *mshta.exe or *wscript.exe or *regsvr32.exe
             or *certutil.exe or *bitsadmin.exe)
```

## 3. Evidence and queries

| # | Query | Purpose | Result |
|---|---|---|---|
| 1 | Q7 on `evtx-*` | Office → child | 4 events with `ParentImage=WINWORD.EXE`; **2 match R5** (`rundll32.exe`, `cmd.exe`) |
| 2 | Q7 on `otrf-*` | negative control | `EXCEL.EXE → AppVDllSurrogate64.exe` — legitimate COM surrogate, correctly silent |
| 3 | Q8 on `signin-public-*` | cloud failures → success | 3 × `50074` → 2 × `0` in ~2 minutes; 1 chain |
| 4 | Q8 on `fixture-signin-*` | logic check at scale | 5 × `50126` (VN) → success (SG); 1 chain |
| 5 | R4 New Terms | new country per user | 1 alert, term `SG`, `17:55:25Z` |

The `cmd` line is the payload's own cleanup:

```
cmd.exe /c ping 127.0.0.1 && del wwlib.dll
```

`ping` is a delay; `del wwlib.dll` removes the sideloaded library after the
loader has mapped it. That single command line separates a real sideloading
case from Office launching a helper.

## 4. Timeline

**Segment A — EVTX capture, 2020-10-17 (UTC shown; original +07)**

| Step | Event | Evidence |
|---|---|---|
| T0 | `...\AppData\Roaming\WINWORD.exe` starts | Sysmon 1 (parent) |
| T0 + 1s | child `C:\Windows\SysWOW64\rundll32.exe` | Q7, match |
| T0 + 3s | child `cmd.exe /c ping 127.0.0.1 && del wwlib.dll` | Q7, match |
| T0 + 4s | `explorer.exe` and a second `WINWORD.EXE` child | Q7, no match |

**Segment B — sign-in data, separate and not orderable against Segment A**

| Step | Event | Evidence |
|---|---|---|
| T0 | 3 × `50074` (MFA required) for one account | Q8 |
| T0 + ~2 min | success (`ResultType 0`) from a new country | Q8, R4 |
| T0 + 1 min | second success, same country | Q8 |

The two segments are presented separately on purpose. A combined timeline would
imply an ordering the data does not support.

## 5. Analysis

**Supported**

- Office-named process spawned a LOLBin and a shell with a self-deleting DLL —
  the defining behaviour of DLL sideloading (T1574.002) delivered through an
  Office-looking binary (T1204).
- The negative control (OTRF Excel → COM surrogate) proves R5 does not fire on
  legitimate Office helper processes.
- In the sign-in data, failures precede a success from a country not seen
  during the failures; the New Terms rule fired on the fixture and on the
  public sample.

**Not supported**

- That Segment A and Segment B are the same incident. They are different
  datasets from different years.
- That the cloud account belongs to the host user — no identity mapping exists
  between the EVTX capture and the sign-in sample.

**Assessment**

Treat each segment on its own merits. A host compromise plus a cloud sign-in
anomaly is a High-severity combination when they share an identity; here they
do not, and the report says so rather than manufacturing a link.

## 6. Decision and containment

| Option | Considered | Chosen | Rationale |
|---|---|---|---|
| Isolate host (Segment A) | yes | **yes (recommended)** | execution via LOLBin, self-deleting DLL |
| Kill rundll32 + cmd tree | yes | yes | stop the loader |
| Quarantine the document and `wwlib.dll` | yes | **yes** | preserve for analysis |
| Revoke sessions (Segment B) | yes | **yes** | success after MFA failures = suspected compromise |
| Reset password + re-register MFA | yes | yes | recommended to owner |
| Block source IP (Segment B) | yes | no | public sample IP is documentation-range |

## 7. Severity and escalation

| Factor | Assessment |
|---|---|
| Execution | confirmed (Sysmon 1, two matching children) |
| Defence evasion | confirmed (self-deleting DLL, Office-named parent) |
| Cloud access | suspected (failures → success, new country) |
| Identity link between segments | **none** |
| Final severity | **High** |
| Escalation | Tier 2 for Segment A; identity team for Segment B |

## 8. Detection improvement

| Finding | Change |
|---|---|
| R5 matches parent **by name**, so it caught a binary copied into `AppData\Roaming` | keep name-based matching; document that a renamed Office binary evades it |
| Office → COM surrogate is legitimate | negative control kept in the dataset so the rule cannot quietly start alerting on it |
| R4 originally hard-coded `country != "VN"` | replaced with New Terms (30-day per-user history) — the hard-coded version was unportable |
| Public sign-in sample has **5 events** | cannot measure false positives; labelled as sample, not validation |
| Two datasets, two years | the report refuses to build one timeline; future versions should label segments at ingestion (`dataset_file` field is already present) |

The most transferable lesson: **a detection that matches on a name must say so**.
R5 works here because the attacker reused the Office name; a rule that required
`Program Files` would have missed the sideload, and a rule that only checks the
name would miss a renamed binary. Both trade-offs are now written down.

---

## Appendix

- Casebook: `casebook/04-office-child-process.md`, `casebook/03-cloud-signin-anomaly.md`
- Indexes: `evtx-scenario4-2026.12.04` (7 docs), `otrf-scenario4-2026.12.04`
  (8,121), `signin-public-2026.12.05` (5), `fixture-signin-2026.12.05` (250)
- Screenshots: `09-scenario4-evtx.png`, `13-signin-q8.png`, `14-r4-public.png`
- Rule exports: `W1-03/r5.json`, `W1-03/r4.json`
- Related: IR-2026-002, IR-2026-003
