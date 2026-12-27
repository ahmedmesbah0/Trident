# Project structure — TRIDENT

An integrated Red / Blue / GRC capstone. Three teams, one lab, one exchange API.
Start with [the rehearsal](demo/README.md) and [the oral defense guide](docs/DEFENSE_AR.md).

```
HatabaV2/
├── README.md              ← start here (live consoles, commands, rules)
├── STRUCTURE.md           ← this map
├── Requirments_Docs/      instructor handouts and team documents (local, excluded from Git)
├── demo/                  recorded exchange and expected receipts
├── Dockerfile             optional fixture image, excludes the offensive executor
├── compose.yaml           isolated rehearsal definition, untested
├── .dockerignore          build inputs allowlist
├── .github/               pull request checklist
├── requirements.txt       Python dependencies for Blue
├── grc_delivery.py        sends pending Blue incidents over HTTPS
├── evaluation-*.json      saved detector and rule measurements
│
├── blue/                  Blue Team SOC (CNC 411) — detect, explain, respond
│   └── README.md          collect → detect (rules + ML) → brief → approve → contain
│
├── grc/                   GRC (CNC 419) — assets, risk, compliance, LLM + RAG
│   ├── README.md          exchange API, console, risk register, audit chain
│   ├── contracts/         GRC's own copy of the exchange schemas
│   ├── samples/           synthetic regulation / SLA / payloads
│   ├── tests/             GRC unit tests (68)
│   └── docs/              GRC design documents
│
├── red/                   Red Team agent (CNC 418) — AI attack on DVWA
│   └── grc_adapter.py     recorded report → flat findings
│
├── lab/                   the lab itself (Proxmox)
│   ├── README.md          host build + scenarios overview
│   ├── ct/                ← the LIVE deployment: install, demos, open consoles
│   ├── tools/             standalone host helpers (measure, verify)
│   ├── dataset/           planned live runs + labelled windows for the matrix
│   ├── win/  lin02/  pve/ build and drive the Windows / Linux / Proxmox hosts
│   └── *.sh / *.service   clone VMs, isolation bridge, collector unit
│
├── contracts/             the exchange JSON Schemas + OpenAPI (profile/finding/incident)
│   └── README.md
│
├── docs/                  project documents
│   ├── README.md
│   ├── SRS_COVERAGE.md    ← what works, per requirement, with live evidence
│   ├── PRD.md TDR.md RUNBOOK.md TASKS.md DESIGN.md LAB.md
│   └── archive/           superseded plans and task cards (history)
│
├── evidence/              results
│   ├── README.md
│   ├── live/              live-lab runs, one folder per task + UTC run id
│   └── red-sample/        a sample Red report + findings
│
├── release/               recorded 9-page report + narrated demo (+ build scripts)
│   └── README.md
│
├── tests/                 Blue unit tests (93)
│
├── collect.py             the host log collector  (pairs with read_events.ps1)
├── read_events.ps1        Windows event reader, loaded by the collector by name
├── evaluate_lab.py        live confusion matrix (M06-05)
└── freeze.py              regenerate the contracts
```

## The three roles on the lab

| Part | Runs on | Code |
|---|---|---|
| Blue SOC, detection, response | CT 4110 `blue-soc` | `blue/` |
| GRC console + exchange API | CT 4114 `trident-grc` | `grc/` |
| Red report adapter | CT 4120 `trident-red` | `red/grc_adapter.py` |

Synthetic data only. The isolated lab has no internet except the SOC's outbound
AI calls (counts/public text only). The production FortiGate is never touched —
it only sends masked, aggregated logs.
