# AI Usage Disclosure

## How AI Was Used (Assistant, Not Autopilot)

- **Role of AI (Antigravity / Gemini):** Used as an engineering assistant to speed up the workflow — generating log-parsing scripts and offline HTML review dashboards (for manual inspection of `http-requests.jsonl`, `cloudtrail.jsonl`, and scanner JSON outputs), providing scanner commands, accelerating **FPA (false-positive analysis)**, drafting reports/PR-ready Terraform & YAML deliverables, and checking syntax/word counts.
- **Scanners actually executed locally:** `checkov 3.4.15` (IaC, Dockerfile, GitHub Actions, secrets), `detect-secrets 1.5.55` (file secrets), `git 2.56.0` (full commit history), `pip-audit 2.10.1` (prod & dev Python SCA), and `bandit 1.9.4` (Python SAST).
- **Manual review by candidate:** Every part was reviewed manually before committing — inspecting raw logs in the offline explorers (Part 1 & Part 2), verifying FPA verdicts (Part 4), reviewing `ai-draft/` rotation/IAM assumptions (Part 3), and adjusting designs based on real judgment (e.g., adding the temporary `AS64501` block + review date, `python-httpx/` tactical block, `02:00–02:15 UTC` job-window alert, `aws:TokenIssueTime` deny, `.csv.gz` suffix scoping, RDS IAM DB auth recommendation, `PodDisruptionBudget`, and Pre-CI → CI → CD gate design).

## Real Mistakes & Scanner Blind Spots Caught

1. **Automated scanner blind spots & severity inversions (Part 4):**
   - Checkov `github_actions` reported **`Passed checks: 20, Failed checks: 0`** — completely missing the Critical `pull_request_target` + PR head checkout + wildcard admin OIDC role chain. Checkov also missed Postgres `5432` open to `0.0.0.0/0` and the leaked AWS key in Git commit `9452476` (HEAD-only scan).
   - `bandit 1.9.4` inverted severities — rating the harmless MD5 cache key (`app.py:50`) **`HIGH/HIGH`**, while rating SQLi (`B608`) `MEDIUM/LOW` and YAML RCE (`B506`) `MEDIUM/HIGH`. `detect-secrets` flagged `http_tokens = "optional"` and GitHub's public TLS CA thumbprint as secrets. `pip-audit` surfaced 39 dev-only CVEs not shipped in the production container.
2. **PowerShell UTF-16LE diff export bug (Part 4 `fixes.diff`):**
   - Exporting `fixes.diff` via PowerShell `>` wrote a UTF-16LE BOM that breaks standard diff tools. Caught by inspecting leading bytes and re-exported with `git diff --output=...` (pure UTF-8).
3. **Catching school-NAT false positives & slow-and-low abuse (Part 1):**
   - A naive AI suggestion would simply lower the login rate limit. Inspecting the logs showed `203.0.113.150` had **30 real logins + 14 false `429`s in 55s** (German school NAT), while `AS64501` stuffing peaked at **4 req/min/IP** and voucher scraping peaked at **3 req/min** — proving IP-only rate limiting alone cannot stop them without app-layer controls.
4. **Pull-request review of `ai-draft/` (Part 3, Task 8):**
   - Caught missing IRSA `:sub`, `secret:prod/*` wildcard, `StringLike` `repo:*` OIDC trust, `ClusterSecretStore` cross-namespace risk, and single-user RDS rotation causing outages against the 3×20 long-lived pool.
5. **Pre-submission self-audit catches (Part 1, Part 3 & CI):**
   - `part3-secrets/terraform/main.tf` initially combined `automatically_after_days = 30` with a weekly Sunday cron (`cron(0 3 ? * SUN *)`), which would rotate every **7 days** instead of 30 — removed the conflicting cron.
   - `part1-cloudflare/FINDINGS.md` initially quoted `AS64501` country counts summing to `896` (`401`s only) instead of `900` (180 each, including the 4 successful `200` takeovers).
   - `.github/workflows/checks.yml` had 3 mutable Action tags (`@v3/@v5/@v2`) and `part3-secrets/ci/deploy.yml` implied direct push to protected `main` — pinned every Action to its full 40-char commit SHA and updated the image bump flow to a bot-branch PR.
