# AI brief, ATT&CK notes, token cost and administrator page

Blue self-test on blue-soc, 2026-12-26 22:08 UTC (27 December in Cairo). The data is synthetic.

| File | What it shows |
|---|---|
| [briefs.txt](briefs.txt) | `lab/ct/brief-e2e.py`: three live cases got ATT&CK notes and an AI brief, every call was counted, only the administrator opened `/admin` |
| [first-prompt.txt](first-prompt.txt) | The run before it with the older prompt. The model copied notes and instructions into its answer, so the prompt and the check became stricter |
| `case-*.png` | The newest case of each scenario with its explanation and notes |
| [blue-admin.png](blue-admin.png) | Tokens, time and cost per call, the daily limit, AI routing, roles and the audit log |
| [blue-movement.png](blue-movement.png) | The log-on graph after the lateral movement test |

OpenRouter received a technique ID, a tier, four counts and the public notes. It received no log line, name or address.
The cost is the public price of the paid model. The lab uses the free one, so nothing was charged.

Limits: the free model sometimes writes its answer twice or cites wrongly. The broker removes the copy and refuses the rest, then the local notes stay.
Five of six and eight of nine calls had a usable answer during these runs. Citations are checked by marker, not by meaning, so a person still reads the brief.
