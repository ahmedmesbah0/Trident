# T-0020 | Full shift, frozen evaluation

![Recall comparison](20261213T123938Z/comparison.svg)

The original test set contains four modified positive examples per platform.
The separate seeded sample uses modified positives throughout. DNS entropy falls,
the authentication count drops and the unusual job changes category. The sample
uses the same small generator. Run IDs are disjoint, but behavioral patterns
can repeat. These measurements cannot estimate field performance.

The rules lost all 108 previously detected positives in aggregate. The forest
did not recover them. Neither arm produced false positives. The model score
is an anomaly measure without calibrated probability. See the JSON for mean
input and score changes by class. There were **zero detector escalations** on
the shifted sample. Separate policy probes marked every case uncertain and
held all 240. A hold cannot protect an event the detector never surfaces.

Keep automation disabled. Collect varied benign sequences and review missed
cases against independent exercises before selecting another threshold.
