# Portfolio summary: soc-investigation-reports-lab

## Overview

Three Tier 1 reports tracing each alert through queries, timeline, containment
decisions, and a concrete detection update, including one report that surfaced
a bug in the rule itself.

## Contents

- 3 Tier 1 reports (8 sections each) plus the reusable template
- 10 alert traces with ±5 minute event windows
- One concrete rule/tuning change per report

## Verification

Each write-up was built after exporting the alert, query counts, and timeline.
Key measurements: `637.58 s` lockout delay, `2.109 s` clean gap, `5,654`
campaign events, and `68 -> 14` alerts after tuning.

## Outcomes

- R3 missed `LogonType 3` (SMB brute force). Fixed to `in (3, 10)`.
- R2 fired `48` times for `8` incidents. Retuned threshold cut it to `14` alerts.
- Datasets from different years were kept as separate labeled segments.
- MTTD is not measured in the lab and is left blank instead of estimated.

## Summary table

| Report | Alert / rule | Key number |
|---|---|---|
| 03 | R3 sequence | 637.58 s lockout gap; 2.109 s clean run |
| 02 | R2 threshold | 48 -> 14 alerts; SYSTEM task with BootTrigger |
| 01 | R5 + R4 | 2 matching Office->shell pairs; 0 false positive on COM surrogate |
