# Part 2 — Leaked AWS Access Key Incident (`svc-report-export`)

## Summary (Read First)

- **What happened:** On `2026-07-07T09:12:03Z`, a developer committed the long-lived IAM access key `AKIAIOSFODNN7EXAMPLE` (user `svc-report-export`, account `111122223333`) to a **public GitHub repository**. Within **7 minutes (`09:19:44Z`)**, an attacker began using it.
- **Confirmed data exfiltration (PII):** **4 daily user-account export files** containing name, email, country, and subscription status (**EU & UK users**) were downloaded from `learnapp-user-exports`:
  - `exports/users-2026-07-06.csv.gz` (`2026-07-07T09:24:06Z`, IP `198.51.100.23`)
  - `exports/users-2026-07-07.csv.gz` (`2026-07-07T09:24:14Z`, IP `198.51.100.23`)
  - `exports/users-2026-07-08.csv.gz` (`2026-07-08T03:10:34Z`, IP `203.0.113.201`)
  - `exports/users-2026-07-09.csv.gz` (`2026-07-09T03:12:41Z`, IP `203.0.113.201`)
- **Hidden persistence (critical catch!):** At `2026-07-07T09:25:24Z`, the attacker abused `SelfManageKeysCompanyBaseline` (`iam:CreateAccessKey`) to mint a **second backdoor key `AKIAI44QH8DHBEXAMPLE`**. Deleting only the leaked key would **not** have stopped the breach — the attacker switched to the backdoor key on 8 Jul and 9 Jul!
- **Regulatory clock:** Awareness began `2026-07-09T06:00Z`. Under **EU GDPR & UK GDPR (Article 33)**, the 72-hour supervisory authority notification deadline expires **`2026-07-12T06:00Z`**.

---

## Task 1 — CloudTrail Timeline (UTC, All 40 Events Analyzed)

| Time (UTC) | Source IP | Access Key | Actor / UA | Actions & Outcome | Classification |
|---|---|---|---|---|---|
| `07-04` to `07-07` `02:00–02:07Z` | `192.0.2.200` | `AKIAIOSFODNN7EXAMPLE` | `aws-sdk-go-v2/1.30.3` (eu-west-1) | 4 daily runs: `ListObjects` (`learnapp-reports-prod`), `PutObject` (`reports/2026-07-0{4..7}.csv`), `PutObject` (`exports/users-2026-07-0{4..7}.csv.gz`). All **succeeded**. | **Legitimate** (`report-exporter` job) |
| `07-07 09:12:03Z` | — | `AKIAIOSFODNN7EXAMPLE` | `dev-intern` | Committed `report-exporter/config/local.env` to public GitHub repo. | Exposure event |
| `07-07 09:19:44Z` | `198.51.100.23` | `AKIAIOSFODNN7EXAMPLE` | `aws-cli/2.15.30` (eu-west-1) | `GetCallerIdentity` (**succeeded**). | **Attacker** (recon) |
| `07-07 09:20:24–09:22:22Z` | `198.51.100.23` | `AKIAIOSFODNN7EXAMPLE` | `aws-cli/2.15.30` (us-east-1 / eu-west-1) | `GetUser`, `ListAccessKeys`, `ListBuckets` (**succeeded**); `ListUsers`, `ListAttachedUserPolicies`, `DescribeRegions`, `RunInstances` ×2 (**AccessDenied / UnauthorizedOperation**). | **Attacker** (enumeration) |
| `07-07 09:23:34–09:24:44Z` | `198.51.100.23` | `AKIAIOSFODNN7EXAMPLE` | `aws-cli/2.15.30` (eu-west-1) | `ListObjects` (`learnapp-user-exports`, `learnapp-reports-prod`), **`GetObject` `users-2026-07-06.csv.gz` & `users-2026-07-07.csv.gz`** (**succeeded**). | **Attacker (Exfiltration #1 & #2)** |
| `07-07 09:25:24Z` | `198.51.100.23` | `AKIAIOSFODNN7EXAMPLE` | `aws-cli/2.15.30` (us-east-1) | **`CreateAccessKey`** on `svc-report-export` → created **`AKIAI44QH8DHBEXAMPLE`** (**succeeded**). | **Attacker (Persistence)** |
| `07-07 09:25:56–09:26:25Z` | `198.51.100.23` | `AKIAIOSFODNN7EXAMPLE` | `aws-cli/2.15.30` (us-east-1 / eu-west-1) | `AttachUserPolicy` (`AdministratorAccess`), `CreateUser` (`support-backup`), `PutBucketPolicy` (`learnapp-user-exports`) — all **AccessDenied**. | **Attacker** (priv-esc / backdoor attempts) |
| `07-07 09:35:02Z` | `203.0.113.99` | `AKIAIOSFODNN7EXAMPLE` | `Boto3/1.34.51` (eu-west-1) | `GetCallerIdentity` (**succeeded**). No follow-up calls. | **Separate third party / automated GitHub scanner** verifying the leaked key |
| `07-08 02:00–02:07Z` | `192.0.2.200` | `AKIAIOSFODNN7EXAMPLE` | `aws-sdk-go-v2/1.30.3` (eu-west-1) | Daily job: `ListObjects`, `PutObject` ×2 (**succeeded**). | **Legitimate** |
| `07-08 03:10:05–03:10:34Z` | `203.0.113.201` | **`AKIAI44QH8DHBEXAMPLE`** | `Boto3/1.34.51` (eu-west-1) | `GetCallerIdentity`, `ListObjects`, **`GetObject` `users-2026-07-08.csv.gz`** (**succeeded**). | **Attacker (Exfiltration #3 via backdoor key)** |
| `07-09 02:00–02:07Z` | `192.0.2.200` | `AKIAIOSFODNN7EXAMPLE` | `aws-sdk-go-v2/1.30.3` (eu-west-1) | Daily job: `ListObjects`, `PutObject` ×2 (**succeeded**). | **Legitimate** |
| `07-09 03:12:41Z` | `203.0.113.201` | **`AKIAI44QH8DHBEXAMPLE`** | `Boto3/1.34.51` (eu-west-1) | **`GetObject` `users-2026-07-09.csv.gz`** (**succeeded**). | **Attacker (Exfiltration #4 via backdoor key)** |

### How Legitimate vs Attacker Use Was Separated
- **Legitimate (`report-exporter`):** Always `192.0.2.200`, always `eu-west-1`, always `aws-sdk-go-v2/1.30.3`, **all 18 events strictly inside `02:00–02:07 UTC`** (a 5–10 min nightly window), strictly `ListObjects` (on `learnapp-reports-prod` only) + `PutObject` (`.csv` / `.csv.gz`) — never `GetObject`, never IAM, never EC2, never `us-east-1`.
- **Attacker:** All **22 events** occurred **outside the `02:00–02:15 UTC` job window**, from unknown IPs (`198.51.100.23`, `203.0.113.201`, plus probe `203.0.113.99`), using `aws-cli` and `Boto3`, started 7 minutes after the public push, attempted `us-east-1` IAM/EC2 (`RunInstances` — confirming compromise), read PII exports (`GetObject`), and created a second access key.

### What Remains a Risk
1. **Backdoor key `AKIAI44QH8DHBEXAMPLE` is still active** and actively harvesting daily exports at ~03:10 UTC (1 hour after the job finishes!).
2. **Stolen key is still in public GitHub history** (forks/clones/scrapers already copied it — rewriting history does not undo exposure).
3. **`SelfManageKeysCompanyBaseline` has zero legitimate use case for a service user** — it allowed the attacker to mint a persistence key. Audit and remove it from all non-human IAM users company-wide.
4. **Over-broad S3 permissions:** `svc-report-export` has `s3:ListAllMyBuckets` on `*` (a service should know its bucket names), `s3:ListBucket` on `learnapp-user-exports` (unused — it only lists `learnapp-reports-prod/reports/`), and `s3:GetObject` (unneeded — the job is write-only!).
5. **Cross-log blast-radius pivot still required:** Search **all** AWS logs (CloudTrail management + **S3 data events across all buckets**, VPC Flow, ALB, GuardDuty) for attacker IPs (`198.51.100.23`, `203.0.113.201`, `203.0.113.99`) — especially `198.51.100.23` which tried `ec2:RunInstances` — and for **any** key created/updated during `07–09 Jul`.
6. **The developer's laptop (`local.env`) and any other keys in that repo** may also be exposed.

---

## Task 2 — Containment & Rotation Plan (Zero Outage for the 02:00 UTC Job)

> **Timing advantage:** It is `06:00 UTC` on 9 Jul — we have **20 hours** before the next `02:00 UTC` job run!

1. **Snapshot evidence & cross-log pivot (06:00–06:05 UTC):** Export full CloudTrail logs (management + S3 data events across all buckets) for account `111122223333` to an immutable forensics bucket. Search for `198.51.100.23`, `203.0.113.201`, `203.0.113.99`, and both keys. Notify Legal/DPO immediately (GDPR 72h clock ends `2026-07-12T06:00Z`).
2. **Audit IAM for any other persistence (06:05 UTC):** Run `aws iam list-access-keys --user-name svc-report-export` and check CloudTrail for any `CreateAccessKey` / `UpdateAccessKey` / `AssumeRole` / `GetSessionToken` across **all** IAM users in the `07–09 Jul` window.
3. **✂️ STEP WHERE ATTACKER ACCESS & SESSIONS ARE CUT (06:10 UTC):**
   - **Pre-check:** Confirm only `192.0.2.200` is the legitimate egress IP of the `eu-west-1` `report-exporter` VM and no other service uses `svc-report-export`.
   - **Action A (immediate):** **Deactivate (not yet delete) the backdoor key `AKIAI44QH8DHBEXAMPLE`** (`aws iam update-access-key --status Inactive`). Zero production impact (the job does not use it).
   - **Action B (immediate):** Attach an **explicit `Deny` inline policy** on `svc-report-export` that:
     - Denies **all actions** when `aws:SourceIp` is NOT `192.0.2.200/32`
     - Denies **any STS session issued before cutover** (`aws:TokenIssueTime < "2026-07-09T06:10:00Z"`, matching `AWSRevokeOlderSessions`) — kills any session minted via the leaked key
     - Denies `s3:GetObject`, `s3:DeleteObject`, `s3:ListAllMyBuckets`, `ec2:*`, and **all `iam:*` actions** (zero use case for this service)
   - **Action C (immediate — bucket policy defense in depth):** Add S3 bucket policies on `learnapp-reports-prod` and `learnapp-user-exports` denying insecure HTTP (`aws:SecureTransport = false`) and denying `s3:GetObject`/`s3:DeleteObject` from `svc-report-export` / `report-exporter-role` (and allowing `s3:GetObject` only to authorized consumer roles).
   - *Result:* Attacker access (and any prior session) from `198.51.100.23`, `203.0.113.201`, and `203.0.113.99` is **completely cut immediately** while the `02:00 UTC` job keeps writing!
4. **Build target keyless auth (06:30–14:00 UTC):**
   - Create an **EC2 IAM role (`report-exporter-role`)** with **zero IAM permissions**, **zero `ListAllMyBuckets`**, **zero `GetObject`**, and **exact object-suffix scoping**:
     - `s3:PutObject` on `arn:aws:s3:::learnapp-reports-prod/reports/*.csv`
     - `s3:PutObject` on `arn:aws:s3:::learnapp-user-exports/exports/users-*.csv.gz` *(note: `.csv.gz`, not `.csv`!)*
     - `s3:ListBucket` on `arn:aws:s3:::learnapp-reports-prod` **only**, conditioned on `s3:prefix = reports/*` (until app team removes the `ListObjects` call completely)
   - Enforce **IMDSv2 (`http_tokens = required`)**, attach the instance profile to the VM, and update `report-exporter` to drop static keys (Go SDK v2 uses the EC2 instance role automatically).
   - *Fallback only if the app cannot switch roles before `02:00 UTC`:* Mint one temporary IP-locked (`192.0.2.200/32`), suffix-scoped key with zero IAM permissions, and delete it immediately after role cutover (prefer direct role cutover with our 20-hour window!).
   - *(Pre-check before cutover:)* Test `sts:GetCallerIdentity` and a dry-run/staging `PutObject` from the VM using the instance role.
5. **Monitor one clean keyless production run (10 Jul `02:00–02:15 UTC`):** Confirm CloudTrail shows `assumed-role/report-exporter-role/...` succeeding with `reports/2026-07-10.csv` and `exports/users-2026-07-10.csv.gz` delivered on time.
6. **🗑️ STEP WHERE OLD CREDENTIALS ARE DELETED (10 Jul `02:30 UTC`):**
   - **Pre-check:** Verify CloudTrail shows **0 legitimate calls** using `AKIAIOSFODNN7EXAMPLE` during the 10 Jul `02:00 UTC` run, and Finance + customer-success exports arrived intact.
   - **Action:** Delete **every** access key created/used in the window (`AKIAIOSFODNN7EXAMPLE` and `AKIAI44QH8DHBEXAMPLE`) and delete the IAM user `svc-report-export` completely.
7. **Hardening & cleanup (Day 2–5):**
   - Remove `SelfManageKeysCompanyBaseline` from all service users company-wide (move workloads to IAM roles / IRSA / OIDC).
   - Fix GitHub secret-scanning routing to an actively monitored security/PagerDuty alias; enable GitHub **push protection**.
   - Make the repo private or purge `local.env` from git history (after rotation, as hygiene only) and scrub `local.env` off `dev-intern`'s laptop.
   - Add KMS CMKs on both buckets and enable the CloudTrail detection rule in `detection.sql` (+ GuardDuty → Slack/PagerDuty).

---

## Task 4 — Update to Manager (5 Lines, Plain English)

1. **What happened:** On 7 July, a developer accidentally pushed a production AWS key to a public GitHub repo; within 7 minutes an attacker used it to copy data and secretly created a second backup key.
2. **Impact:** Four daily customer export files (names, emails, countries, and subscription statuses for EU and UK users) were downloaded by the attacker on 7, 8, and 9 July. No admin access or compute takeover succeeded.
3. **Done now:** We are disabling the attacker's backup key, locking the old key to only our report server's IP without download or key-creation rights, and preserving forensic logs — **without interrupting tonight's customer reports**.
4. **Pending:** Within 24 hours we move the report job to a keyless AWS role, verify one successful run, then permanently delete both keys and the old user account. We are also fixing the unmonitored alert mailbox and GitHub push protection.
5. **Who needs to know:** **Legal & Data Protection Officer immediately** (EU/UK GDPR 72-hour breach reporting deadline is **12 July, 06:00 UTC**), Head of Engineering/CTO, Customer Success (for affected enterprise customers if required), and Finance (no outage expected, standby notice only).
