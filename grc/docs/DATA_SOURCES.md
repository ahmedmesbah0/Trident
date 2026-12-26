# Data to Download / Prepare

### 6. Data to download / prepare

Do not download everything blindly. Start with the open official sources below, record each source URL/version/license in a source manifest, and only then import it. ISO standards are copyrighted commercial publications; use university/library access or purchase. Do not use unofficial copies.

| Priority | Dataset / source | How to use it |
| --- | --- | --- |
| P0 | NIST SP 800-30 Rev. 1 — https://csrc.nist.gov/pubs/sp/800/30/r1/final | Risk assessment methodology reference; download official PDF from NIST page. |
| P0 | NIST SP 800-34 Rev. 1 — https://csrc.nist.gov/pubs/sp/800/34/r1/upd1/final | Contingency planning/BIA reference; use official BIA template linked from NIST page. |
| P0 | NIST CSF 2.0 — https://www.nist.gov/cyberframework | Use framework PDF, quick-start guides and official informative-reference mappings. |
| P0 | NIST SP 800-53 Rev. 5, Release 5.2.0 — https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final | Use official OSCAL JSON/XML/YAML control catalog where offered; record release 5.2.0. |
| P1 | GDPR Regulation (EU) 2016/679 — https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng/ | Official EUR-Lex legal text; retain article numbers and version metadata. |
| P1 | PCI DSS v4.0.1 — https://www.pcisecuritystandards.org/document_library/ | Download from PCI SSC Document Library; observe use terms. |
| P1 | ISO/IEC 27001:2022 — https://www.iso.org/standard/27001 | Obtain legally via university/library or purchase; do not redistribute copyrighted text. |
| P1 | ISO/IEC 42001:2023 — https://www.iso.org/standard/42001 | Obtain legally via university/library or purchase; do not redistribute copyrighted text. |
| P1 | Egypt PDPL Law 151/2020 | Obtain the authoritative Arabic/English text from an official Egyptian government/legal source or university library. Verify executive regulations and current status with instructor/legal source before treating obligations as definitive. |
| P0 | Synthetic enterprise dataset — created by team | Create fictional assets, policies, owners, budgets, risks, evidence, incidents and recovery values; never use real company records. |

### 6.1 Suggested synthetic seed package

| File | Contents | Minimum starting rows |
| --- | --- | --- |
| frameworks.json | Framework names, versions, publishers, source URLs and access/license notes. | 5–7 framework records |
| assets.json | Fictional enterprise assets, owners, criticality, MTD/RPO and dependencies. | 10–15 assets |
| controls.json | Team-authored controls plus legally usable NIST control seed data. | 30–50 controls |
| requirements.json | Selected, manually verified requirements with citations to source documents. | 20–30 requirements |
| evidence.json | Synthetic policy excerpts, configuration review records and test evidence. | 20–30 evidence items |
| risks.json | Synthetic threat scenarios, likelihood/impact, controls and treatment state. | 10–15 risks |
| safeguards.json | Candidate safeguards, costs, applicability and estimated risk reduction. | 10–20 safeguards |
| bia.json | Synthetic MTD/RTO/WRT/RPO and recovery-site options. | 5–10 BIA records |
| red_findings.json | Mock verified findings, including a multi-step chain example. | 3–5 events |
| blue_incidents.json | Mock incident/containment events and timing metrics. | 3–5 events |

The seed package is for engineering and evaluation, not a claim that the team has achieved compliance with those standards. Every imported source must carry publisher, edition/version, URL, retrieval date and license/access status.

### 6.2 Optional model resources

Embedding model: evaluate a multilingual embedding model such as BAAI/bge-m3 or intfloat/multilingual-e5-base if local embedding is required. Benchmark English and Arabic retrieval on your own labeled queries before selecting one.

LLM: select one approved hosted API or a local model after deciding whether local-only operation is mandatory. Keep the provider behind an interface. Use synthetic sample documents only with external APIs.

Do not train or fine-tune a model in the first release. Model fine-tuning is not needed to satisfy the stated GRC requirements.