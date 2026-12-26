# GitHub and Collaboration Rules

### 9. GitHub and collaboration rules

Use one shared private repository with clearly separated grc/, red/, blue/ and integration/contracts/ modules if the team uses a monorepo; GRC implementation stays independently runnable.

Use feature branches; every task ID maps to a GitHub Issue and branch/PR. Example branch: feature/GRC-0403-pgvector-retrieval.

Every PR includes task ID, summary, changed files, tests run, test output, risks and screenshots/logs where relevant.

Require at least one peer review and passing CI before merge.

Do not commit .env, API keys, real personal data, proprietary enterprise documents or unauthorized target information.

Keep ADRs for architecture changes and update the requirements traceability matrix when scope changes.