# TRIDENT · CNC 411 Blue Team

**First working demo** — Start Blue alone, load one mock asset, normalize two related events, explain one alert, make a dry-run decision and send a timed incident to a mock receiver. Start with T-0001–0004 and one sample each from T-0005, 0008, 0010, 0012, 0014 and 0016. Use a fixed prediction for this wiring check only.

**Course minimum** — Finish T-0001 through T-0019. This includes all 13 Blue features in M05–M07 and Blue’s part of all six shared M01 features. P0 and P1 are both required. T-0020 adds optional depth. No Red or GRC backend is assigned here.

[Implementation guide](implementation.md) · [Test protocol](tests.md) · [Example exchange](../../../tests/blue.json)

## Milestones

| Gate | Exit condition |
|---|---|
| 0 · Weeks 1–2 | Team, private repository, safety boundaries and lab access confirmed. |
| 1 · Week 4 | Submit Blue designs for the joint SRS, privacy and scope assumptions, contract examples and business canvas. Complete the architecture review. |
| 2 · Week 9 | P0 foundations, independent Compose startup and API-01 → API-03 → API-04 smoke exchange with API-02 tags. Start P1 work in parallel. Fixture checks alone cannot close live requirements. |
| 3 · Week 12 | Finish P1, repeat all P0 tests live, exercise faults and modified inputs, capture measurements and prepare report and video. |
| 4 · Final week | Live Blue presentation, joint Purple exercise and individual code defense. |

These are syllabus weeks. Confirm actual dates with the instructor. Gate numbers indicate checkpoints, not task order. Follow card dependencies. Split collection, evidence intake and peer mocks across the three members after the contract freeze.

## Task board

Ahmed coordinates Blue and infrastructure. Assignments to Ziad and Youssef are proposed Blue contributions. All members implement, test, review and present. Track owners, dates and blockers in GitHub Issues. Use feature branches, passing tests and one peer approval per PR. Hold weekly progress and integration meetings and record decisions.

| Task | Outcome | Lead | Gate | SRS |
|---|---|---|---|---|
| [T-0001](../task/T-0001.md) | Prepare the isolated lab | Ahmed | 0 | M01-01 |
| [T-0002](../task/T-0002.md) | Freeze the Blue design | All | 1 | – |
| [T-0003](../task/T-0003.md) | Start the standalone SOC | Ahmed | 2 | M01-06 |
| [T-0004](../task/T-0004.md) | Read asset profiles | Youssef | 2 | M01-02 |
| [T-0005](../task/T-0005.md) | Collect perimeter logs | Ahmed | 2 | M05-01 |
| [T-0006](../task/T-0006.md) | Collect Windows and AD logs | Ziad | 2 | M05-02 |
| [T-0007](../task/T-0007.md) | Collect Linux logs | Youssef | 2 | M05-03 |
| [T-0008](../task/T-0008.md) | Normalize and separate exercise tags | Ahmed | 2 | M05-04 M01-03 |
| [T-0009](../task/T-0009.md) | Receive verified evidence | Ziad | 2 | M01-04 |
| [T-0010](../task/T-0010.md) | Correlate multi-stage events | Ziad | 3 | M06-01 |
| [T-0011](../task/T-0011.md) | Train the behavioral baseline | Ziad | 3 | M06-02 |
| [T-0012](../task/T-0012.md) | Explain decisions and triage | Ahmed | 2 | M06-03 M06-04 |
| [T-0013](../task/T-0013.md) | Evaluate detection quality | Youssef | 2 | M06-05 |
| [T-0014](../task/T-0014.md) | Enforce response policy | Youssef | 2 | M07-02 M07-03 |
| [T-0015](../task/T-0015.md) | Implement reversible response drivers | Ahmed | 3 | M07-01 |
| [T-0016](../task/T-0016.md) | Verify mitigation and send incident KPIs | Youssef | 2 | M01-05 M07-04 |
| [T-0017](../task/T-0017.md) | Prove the interface exchange | All | 2 | – |
| [T-0018](../task/T-0018.md) | Validate live scenarios and failures | All | 3 | – |
| [T-0019](../task/T-0019.md) | Submit and defend CNC 411 | All | 4 | – |
| [T-0020](../task/T-0020.md) | Optional drift study | Ziad | Stretch | E02-01 |

## What earns the 100 course points

| Points | Evidence to bring |
|---|---|
| 30 · Engineering | Four source families, normalization and correlation timelines from T-0005–0010. |
| 20 · AI and safety | Training splits, explanations, measured confusion matrix, threshold choice, approval and rollback logs from T-0011–0015. |
| 20 · Interoperability | Profiles, tags, chain evidence, virtual patch validation and incident receipts from T-0004, 0008, 0009, 0016–0017. |
| 15 · Live defense | Three live scenarios, integrated handoff and individual answers from T-0018–0019. |
| 15 · Documentation | SRS, canvas, report, video, reproducible release and contribution history. |

## Submission checklist

- [ ] **8–10 page PDF.** Title, CNC 411, names and IDs, contribution breakdown, architecture and exchange diagram, tools and versions. Answer Project B §4 A–D using 3–4 architecture decision records covering collection, rules vs ML, response safety and integration. Include setup, environment variables, API examples, limitations and AI disclosure.
- [ ] Put measured confusion matrices, threshold trade-offs and separate response results in the report body. Include dashboard screenshots, explained alerts, before/after telemetry, approvals, mitigation, KPI receipts and overhead.
- [ ] **3–5 minute narrated video.** Show isolated topology and profile, three multi-stage cases with live ingestion, ML and cited triage, response and false-positive gates, then incident export.
- [ ] **5–7 minute live presentation plus Q&A.** Budget 45 seconds for setup, 75 seconds per scenario, 60 seconds for KPI handoff and 30 seconds for limitations. Rehearse joint peer exchange separately.
- [ ] **Private GitHub release.** Include README with prerequisites, diagram, installation and API docs, Dockerfile, Compose, sanitized configuration, commented parsers, ML training/inference/evaluation, triage, drivers, authorized lab simulation harness, sample data, peer mocks, tests and evidence index. Exclude secrets and personal records.

## Source decisions

All six originals remain in `Requirments_Docs/`. The integrated capstone handout Project B §§1–9 defines grading and live evidence. Enterprise SRS v2 §§1–7 supplies feature wording on the cards, priority and gates. Shared API features describe the whole exchange. Blue consumes API-01, preserves API-02, receives API-03 and sends API-04. Peer implementation remains outside this plan.

The TRIDENT proposal supplies the stack options and timing convention. The team contract supplies roles, review and safety rules. Use the signed contract to confirm section details where the proposal differs. Step 1 individual research informs lab planning only. Confirm available devices and permissions. Follow policy.txt for automation. The broader enterprise bonus is deferred. Unseen evaluation, a drift rehearsal, peer exchange and failure tests remain in the baseline.
