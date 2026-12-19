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
- **Legitimate (`report-exporter`):** Only `192.0.2.200`, only `eu-west-1`, always `aws-sdk-go-v2/1.30.3`, always `02:00–02:07 UTC`, strictly `ListObjects` + `PutObject` (never `GetObject`, never IAM, never `us-east-1`).
- **Attacker:** Unknown IPs (`198.51.100.23`, `203.0.113.201`, plus probe `203.0.113.99`), `aws-cli` and `Boto3`, started 7 minutes after the public push, accessed `us-east-1` IAM/EC2, called `GetObject` on PII exports, and created a second access key.

### What Remains a Risk
1. **Backdoor key `AKIAI44QH8DHBEXAMPLE` is still active** and actively harvesting daily exports at ~03:10 UTC (1 hour after the job finishes!).
2. **Stolen key is still in public GitHub history** (forks/clones/scrapers already copied it — rewriting history does not undo exposure).
3. **`SelfManageKeysCompanyBaseline` allows any compromised IAM user to mint persistence keys.**
4. **`svc-report-export` has `s3:GetObject` (unneeded — the job only writes!)** and `s3:ListAllMyBuckets` on `*`.
5. **The developer's laptop (`local.env`) and any other keys in that repo** may also be exposed.
6. **Check `learnapp-reports-prod`:** No `GetObject` appeared on `reports/` in this export, only `ListObjects`, though verify bucket versioning/CloudTrail completeness from 09 Jul `03:12Z` to containment.

---

## Task 2 — Containment & Rotation Plan (Zero Outage for the 02:00 UTC Job)

> **Timing advantage:** It is `06:00 UTC` on 9 Jul — we have **20 hours** before the next `02:00 UTC` job run!

1. **Snapshot evidence (06:00–06:05 UTC):** Export full CloudTrail logs for account `111122223333` (especially `AKIAI44QH8DHBEXAMPLE` and `svc-report-export`) to an immutable forensics bucket. Notify Legal/DPO immediately (GDPR 72h clock ends `2026-07-12T06:00Z`).
2. **Check IAM for any other persistence (06:05 UTC):** Run `aws iam list-access-keys --user-name svc-report-export`, check for any newly created roles/policies/SSH keys/service accounts, and verify no other keys were committed in the repo.
3. **✂️ STEP WHERE ATTACKER ACCESS IS CUT (06:10 UTC):**
   - **Pre-check:** Confirm only `192.0.2.200` is the legitimate egress IP of the `eu-west-1` `report-exporter` VM and no other service uses `svc-report-export`.
   - **Action A (immediate):** **Deactivate (not yet delete) the backdoor key `AKIAI44QH8DHBEXAMPLE`** (`aws iam update-access-key --status Inactive`). Zero production impact (the job does not use it).
   - **Action B (immediate):** Attach an **explicit `Deny` inline policy** on `svc-report-export` blocking:
     - All actions when `aws:SourceIp` is NOT `192.0.2.200/32`
     - `s3:GetObject` (job only needs `ListBucket` + `PutObject`)
     - `iam:CreateAccessKey`, `iam:UpdateAccessKey`, `iam:DeleteAccessKey`, `s3:ListAllMyBuckets`
   - *Result:* Attacker access from `198.51.100.23`, `203.0.113.201`, and `203.0.113.99` is **completely cut immediately** while the job keeps working at `02:00 UTC`!
4. **Build target keyless auth (06:30–14:00 UTC):**
   - Create an **EC2 IAM role (`report-exporter-role`)** with least privilege only: `s3:PutObject` on `arn:aws:s3:::learnapp-reports-prod/reports/*` and `arn:aws:s3:::learnapp-user-exports/exports/*`, plus `s3:ListBucket` scoped with `s3:prefix` condition. Enforce **IMDSv2 (`http_tokens = required`)**.
   - Attach the instance profile to the `report-exporter` VM.
   - Update `report-exporter` config to remove static `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` (Go SDK v2 automatically uses the EC2 instance role).
   - *(Pre-check before cutover:)* Run a dry-run test (`--dry-run` or staging prefix upload) from the VM verifying the instance role succeeds via `sts:GetCallerIdentity` and `PutObject`.
5. **Monitor one clean keyless production run (10 Jul `02:00–02:15 UTC`):** Confirm `CloudTrail` shows `assumed-role/report-exporter-role/...` succeeding with `reports/2026-07-10.csv` and `exports/users-2026-07-10.csv.gz` written on time.
6. **🗑️ STEP WHERE OLD CREDENTIALS ARE DELETED (10 Jul `02:30 UTC`):**
   - **Pre-check:** Verify CloudTrail shows **0 legitimate calls** using `AKIAIOSFODNN7EXAMPLE` during the 10 Jul `02:00 UTC` run, and Finance + customer-success exports arrived intact.
   - **Action:** Delete **both** access keys (`AKIAIOSFODNN7EXAMPLE` and `AKIAI44QH8DHBEXAMPLE`) and delete the IAM user `svc-report-export` completely.
7. **Hardening & cleanup (Day 2–5):**
   - Remove `SelfManageKeysCompanyBaseline` company-wide (move service accounts to IAM roles / IRSA / OIDC).
   - Fix GitHub secret-scanning routing to an actively monitored security/PagerDuty alias; enable GitHub **push protection**.
   - Make the repo private or purge `local.env` from git history (after rotation, as hygiene only) and scrub `local.env` off `dev-intern`'s laptop.
   - Add KMS CMK + bucket policy denying `GetObject` except to authorized consumer roles.
   - Enable the CloudTrail detection rule in `detection.sql` (and route GuardDuty findings to Slack/PagerDuty).

---

## Task 4 — Update to Manager (5 Lines, Plain English)

1. **What happened:** On 7 July, a developer accidentally pushed a production AWS key to a public GitHub repo; within 7 minutes an attacker used it to copy data and secretly created a second backup key.
2. **Impact:** Four daily customer export files (names, emails, countries, and subscription statuses for EU and UK users) were downloaded by the attacker on 7, 8, and 9 July. No admin access or compute takeover succeeded.
3. **Done now:** We are disabling the attacker's backup key, locking the old key to only our report server's IP without download or key-creation rights, and preserving forensic logs — **without interrupting tonight's customer reports**.
4. **Pending:** Within 24 hours we move the report job to a keyless AWS role, verify one successful run, then permanently delete both keys and the old user account. We are also fixing the unmonitored alert mailbox and GitHub push protection.
5. **Who needs to know:** **Legal & Data Protection Officer immediately** (EU/UK GDPR 72-hour breach reporting deadline is **12 July, 06:00 UTC**), Head of Engineering/CTO, Customer Success (for affected enterprise customers if required), and Finance (no outage expected, standby notice only).
