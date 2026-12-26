# CNC 411 verification protocol

[Plan](plans.md) · [Implementation](implementation.md)

Run `python -m unittest discover -s tests -v` from the project root. The included checks validate planning artifacts, fixture consistency and reference calculations only. All application, lab and peer tests below remain **pending**.

For every case store task ID, commit, mode, UTC time, inputs, expected result, actual result, pass/fail, reviewer and evidence path. Keep synthetic evidence under `evidence/T-xxxx/run-id/`. Do not count fixture passes as live passes.

## Week 9 smoke test

1. Reset storage. With peers unavailable start the Blue container using fixtures. Load the [sample](../../../tests/blue.json). Repeat against HTTP peers in integrated mode.
2. Resolve the tier-2 asset. Process telemetry independently, then join exercise tags and the verified two-step finding. Expect one timeline with matching asset and run IDs. Changing tags alone leaves prediction unchanged.
3. Show the explanation, hold for approval and record a synthetic approved outcome. Send the incident. Confirm the receiver stores exactly one revision. The sample represents an already completed exercise.
4. Replay the same message, then change its content without a new revision. Expect one unchanged record and a conflict. Remove proof and expect rejection. Stop the receiver mid-delivery. Verify pending status and exactly one stored revision after recovery.
5. Deliver the incident before the finding. Preserve the alert, mark the missing link and reconcile on arrival. Reject impossible clock order. Unknown assets or stale profiles must prevent automatic action.

## Live release scenarios

Use instructor-approved simulations in resettable isolated VMs. Capture live telemetry, cited detection, approval state, actual lab response, independent verification, recovery and API receipt for each. Run a benign look-alike alongside each scenario. Check the control stays available.

| Case | Signals to observe | Expected evidence |
|---|---|---|
| Network · T1071.004 | Unusual DNS behavior followed by related perimeter activity across two feeds | Joined network timeline, anomaly explanation, authorized temporary lab firewall restriction and successful restoration. Compare ordinary DNS. |
| Windows/AD · T1110.003 | Correlated failed authentication activity followed by a test-account session | Windows events and user context, no account change until approval, verified test-account recovery. Compare routine mistyped logins. |
| Linux · T1053 | Scheduler change followed by unusual process activity | Audit and process evidence, approval before lab host isolation, restored host health. Compare authorized maintenance. |

For virtual patch validation link the original verified multi-step finding to an approved reassessment of the same case. Require evidence the mitigation held and benign traffic still works. Mark inconclusive retests unresolved.

## Response decision table

Apply the first matching row. Use a separately validated response threshold. Default to review until it is set.

| Condition | Required outcome |
|---|---|
| Outside scope or protected infrastructure | Deny even with approval. Zero driver calls. |
| Stale or missing context, poor visibility, missing explanation, uncertainty or below threshold | Hold and alert analyst. No automatic action. |
| Tier 1–2 or any high-impact action | Require a fresh authorized decision bound to this action. Denial, expiry or replay makes zero calls. |
| Tier 3–4, reversible low impact, score at or above threshold | Automatically execute once, verify state and roll back on expiry. |
| Other or unknown | Hold for review. |

Test each tier just below, exactly at and above threshold. Test driver timeout and failed readback. Do not retry a change until state is reconciled. Track incorrect containment, approval compliance, successful rollback and service interruption separately from detector accuracy.

## Experimental results to collect

- Split balanced benign and malicious windows by entire exercise into training, validation and held-out sets. Record class counts by platform, seed, versions, thresholds and missing sources. Reserve an unseen case. Vary noise and remove one source. Repeat with modified inputs for the Gate 3 drift rehearsal.
- Compare rules, model and combined alerts. Sweep at least three thresholds on validation. Choose the best recall within a documented false-positive budget. If none qualifies, keep automation off. Freeze the choice before final testing.
- Report TP, TN, FP, FN, precision TP/(TP+FP), recall TP/(TP+FN), F1 2TP/(2TP+FP+FN), accuracy (TP+TN)/total and false-positive rate FP/(FP+TN). Mark undefined denominators N/A. A scorer example with 3 TP, 4 TN, 1 FP and 2 FN gives 75% precision, 60% recall, 66.67% F1, 70% accuracy and 20% false positives.
- Use the proposal convention in seconds. Detection minus start gives 10, containment minus detection gives 30 and recovery minus detection gives 90 for the sample. Report means across completed intervals with sample counts and unresolved counts separately. Missing times remain null. Never substitute zero.
- Measure CPU, memory, dropped records and ingest latency over equal workloads before and after collection. Record the actual trade-off. Report failed scenarios and limits alongside successes.
