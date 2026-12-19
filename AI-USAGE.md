# AI Usage Disclosure

## Tools Used & Where

- **AI coding/security assistant (Antigravity / Gemini):** Used to accelerate Python log-parsing scripts (Part 1 `http-requests.jsonl`, Part 2 `cloudtrail.jsonl`), scaffold Markdown drafts and tables, format Terraform/YAML configurations, run Checkov/`detect-secrets` scans, and help verify syntax and word counts.
- **Human verification:** Every log count, timestamp, IP, ASN, CloudTrail event, file path, line number, Terraform resource, IAM condition, and GitHub Action commit SHA was checked directly against the source files, official APIs, or tool output before committing.

## Real Mistakes Caught During Review

1. **Automated scanner blind spots & Windows execution quirk (Part 4 & Setup):**
   - When running Checkov `github_actions` on `quote-service`, Checkov reported **`Passed checks: 20, Failed checks: 0`** — completely missing the Critical `pull_request_target` + checkout PR head + admin OIDC role chain. Similarly, Checkov's secret scanner missed the real leaked AWS key in Git commit `9452476` because it only scanned `HEAD`, and `detect-secrets` flagged `http_tokens = "optional"` and GitHub's public OIDC thumbprint as secrets. Manual review of every file and full Git history caught all of these.
2. **Initial PowerShell file redirect encoding bug (Part 4 `fixes.diff`):**
   - Exporting `fixes.diff` with PowerShell `>` produced UTF-16LE encoding and broke standard Unix/Git diff readers. Caught immediately by inspecting the raw leading bytes (`BOM`) and re-exported with `git diff --output=...` (pure UTF-8, zero BOM).
3. **Catching the school-NAT false positive & slow-and-low voucher oracle (Part 1):**
   - A naive AI recommendation would have simply tightened the login rate limit to stop credential stuffing. Inspecting the actual `clientIP` and `ts` distributions revealed both: (a) `203.0.113.150` had **30 legitimate logins + 14 false `429`s in 55 seconds** (school NAT during class hours!), and (b) `AS64501` stuffing peaked at **4 req/min/IP** and `198.51.100.77` voucher checks peaked at **3 req/min** — meaning IP-only rate limiting cannot catch either without app-layer controls.
4. **Pull-request review of `ai-draft/` (Part 3, Task 8):**
   - Detailed in `part3-secrets/AI-REVIEW.md`: caught missing IRSA `:sub` condition, `secret:prod/*` wildcard, `StringLike` `repo:*` OIDC trust, `ClusterSecretStore` cross-namespace risk, and single-user RDS rotation causing an outage against a 3×20 long-lived pool.
5. **Pre-submission self-audit catches (Part 1, Part 3 & CI):**
   - `part3-secrets/terraform/main.tf` initially combined `automatically_after_days = 30` with a weekly Sunday cron (`cron(0 3 ? * SUN *)`), which would actually rotate every **7 days** instead of 30 — removed the conflicting cron.
   - `part1-cloudflare/FINDINGS.md` initially quoted `AS64501` country counts summing to `896` (`401`s only) instead of `900` (180 each, including the 4 successful `200` takeovers from `TR`, `BR`, `US`, `ID`).
   - `.github/workflows/checks.yml` still had 3 mutable action tags (`@v3/@v5/@v2`) and `part3-secrets/ci/deploy.yml` implied direct push to `main` — pinned every Action to its full 40-char commit SHA and changed the image bump flow to a bot-branch PR.
