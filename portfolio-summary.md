# Portfolio summary — soc-investigation-reports-lab

## Problem

Investigation write-ups usually stop at the alert. This repository starts from
the alert, shows the query and the numbers behind it, and ends with what the
analyst decided and why — including the case where the investigation found the
rule itself was wrong.

## What I built

- 3 Tier 1 reports (8 sections each) + the template they follow
- 10 alert traces with ±5 minute event windows
- Every report ends with one concrete detection change

## How I tested it

Reports were written only after the alert, the query result and the timeline
were reproducible from the exported events. Numbers are measurements: 637.58 s
lockout delay, 2.109 s clean gap, 5,654 campaign events, 68 → 14 alerts after
tuning.

## What happened

- R3 excluded LogonType 3 → SMB brute force would never alert. Fixed.
- R2 fired 48 times for 8 incidents → threshold retuned to 14 alerts.
- Two datasets from different years cannot share a timeline → kept as labelled
  segments.
- MTTD is not measured; stated rather than estimated.

## What I can do for you

- Produce a report a Tier 2 analyst can act on without follow-up questions.
- Build timelines from raw events and quantify the gap that matters.
- Separate what the evidence supports from what it merely suggests.
- Convert an investigation finding into a tested detection change.

## Evidence

| Report | Alert / rule | Key number |
|---|---|---|
| 03 | R3 sequence | 637.58 s lockout gap; 2.109 s clean run |
| 02 | R2 threshold | 48 → 14 alerts; SYSTEM task with BootTrigger |
| 01 | R5 + R4 | 2 matching Office→shell pairs; 0 false positive on COM surrogate |
