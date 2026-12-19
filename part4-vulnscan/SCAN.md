# Part 4 — Vulnerability Scan, Triage & Fix (`quote-service`)

> **Environment note:** Docker, `trivy`, `gitleaks`, and `semgrep` were not installed on this Windows host, so scanning used **Checkov 3.4.15** (IaC + Dockerfile + GitHub Actions + secrets), **detect-secrets 1.5.55**, **Git history scanning**, and **manual SAST/code review** (covering `app.py`, `Dockerfile`, `requirements*.txt`, `infra/main.tf`, `.github/workflows/ci.yml`). No Docker build was executed; `Dockerfile` was reviewed statically.

---

## Task 1 — Scanners Run (Exact Commands & Tool Versions)

| Category | Tool & Version | Exact Command |
|---|---|---|
| IaC / Dockerfile / CI / Secrets (HEAD) | `checkov 3.4.15` | `python -m checkov.main -d <clone> --quiet --compact --framework terraform,dockerfile,github_actions,secrets` |
| Secrets (files) | `detect-secrets 1.5.55` | `python -m detect_secrets scan --all-files` (inside `<clone>`) |
| Secrets (Git history) | `git 2.56.0.windows.4` | `git log -p -S "AKIA" --oneline` |
| SAST / Dependency / CI logic | Manual review | Line-by-line review of `app.py`, `requirements.txt`, `requirements-dev.txt`, `infra/main.tf`, `.github/workflows/ci.yml`, `Dockerfile` |

---

## Task 2 — Unified Triage Table (Merged, Deduplicated)

| # | Finding | Where | Tool(s) That Saw It | Verdict | Severity (Context) | Reasoning |
|---|---|---|---|---|---|---|
| 1 | **`pull_request_target` + PR checkout + admin OIDC role = full AWS account takeover from any PR** | `.github/workflows/ci.yml:3,16,19` & `infra/main.tf:107-130` | **Manual only** *(Checkov `github_actions` reported 20/20 passed!)* | **True Positive** | **Critical** | Untrusted PR code runs `pytest` with `quote-service-ci` (`Action: "*"`, `Resource: "*"`, `StringLike: "repo:learnapp/*"`). |
| 2 | **Hardcoded AWS access key in Git history** (`AKIAQ4QUOTESVC7XJK3M`, commit `9452476`, deleted in `e4bba21`) | `config.py` (git history) | **Git history scan** *(HEAD-only Checkov & `detect-secrets` missed it!)* | **True Positive** | **Critical** | Deleting a key from `HEAD` does not revoke it — anyone cloning the repo history still holds the key until deactivated/deleted in IAM. |
| 3 | **Unsafe YAML deserialization (RCE) on unauthenticated import endpoint** (`yaml.load(..., FullLoader)` + `PyYAML==5.3.1`) | `app.py:87`, `requirements.txt:4` | **Manual / SAST** *(CVE-2020-14343)* | **True Positive** | **Critical** | `PyYAML 5.3.1` `FullLoader` permits arbitrary Python code execution on untrusted HTTP POST bodies to `/api/quotes/import`. |
| 4 | **SQL injection in search endpoint** (`LIKE '%%%s%%' % author`) | `app.py:79` | **Manual / SAST** | **True Positive** | **High** | Direct string interpolation lets any caller manipulate SQLite queries (and will become Postgres SQLi next quarter). |
| 5 | **Public read S3 export bucket (`Principal: "*"`) & missing Public Access Block/encryption** | `infra/main.tf:28-44` | Checkov (`CKV_AWS_70`, `CKV2_AWS_6`, `CKV_AWS_145`, `CKV_AWS_21`, `CKV_AWS_18`) | **True Positive** | **High** | Exposes all exported CSVs to the public internet without versioning, encryption, or access logging. |
| 6 | **EC2 allows IMDSv1 (`http_tokens = "optional"`) & shares SG with DB** | `infra/main.tf:73-78` | Checkov (`CKV_AWS_79`, `CKV2_AWS_41`) | **True Positive** | **High** | Any SSRF/RCE (like #3!) can query `169.254.169.254` without session tokens to steal instance metadata/credentials. |
| 7 | **Postgres port `5432` open to `0.0.0.0/0`** | `infra/main.tf:53-59` | **Manual only** *(Checkov flagged egress `CKV_AWS_382`, missed 5432 ingress!)* | **True Positive** | **Medium now / High next quarter** | SQLite is used today, so not live yet — **must** be restricted to the app SG before next quarter's Postgres migration. |
| 8 | **EOL base image (`python:3.8`), runs as root, `COPY .env /app/.env`** | `Dockerfile:1,7,10` | Checkov (`CKV_DOCKER_3`, `CKV_DOCKER_2`) + Manual | **True Positive** | **High** | Python 3.8 reached EOL in Oct 2024 (no security patches); copying `.env` bakes secrets permanently into the image layer; runs as root. |
| 9 | **Unused/outdated vulnerable dependencies** (`paramiko==2.4.0`, `requests==2.19.1` dev) | `requirements.txt:5`, `requirements-dev.txt:3` | Manual (dependency review) | **True Positive** | **Low** | Neither `paramiko` nor `requests` is imported by `app.py` (remove unused deps; update dev test pin). |
| 10 | **Missing `HEALTHCHECK`, detailed monitoring, EBS optimization, S3 CRR/notifications** | `Dockerfile`, `infra/main.tf` | Checkov (`CKV_DOCKER_2`, `CKV_AWS_126/135/144`, `CKV2_AWS_61/62`) | **Low / Noise** | **Low** | Nice hardening/ops defaults, not release blockers for a small service (note: still enable S3 lifecycle + encryption). |
| 11 | **MD5 used in `cache_key()`** | `app.py:50` | Manual / typical SAST | **False Positive** | **None / Info** | Used strictly for a non-secret in-memory cache key, never for passwords, tokens, or integrity verification. |
| 12 | **`subprocess.run(["git", "rev-parse", "--short", "HEAD"])`** | `app.py:61-63` | Manual / typical SAST | **False Positive** | **None / Info** | Fixed argv list, `shell=False`, zero user input. (Minor note: `.git` may not exist in production containers — bake SHA at build time.) |
| 13 | **`AKIAZ7FIXTURE5TESTX2` in test fixture** | `tests/fixtures/fake_credentials.json:2-3` | Checkov (`CKV_SECRET_2/6`), `detect-secrets` | **False Positive** | **None / Info** | Intentional synthetic fixture tested by `test_export_config_shape()` (`fake and unused`). Allowlist exact fingerprint, not folder. |
| 14 | **`http_tokens = "optional"` & GitHub OIDC `thumbprint_list` flagged as secrets** | `infra/main.tf:77,94` | `detect-secrets` | **False Positive** | **None** | `http_tokens` is a keyword collision (though IMDSv1 itself is finding #6); the SHA-1 thumbprint is GitHub's public TLS CA fingerprint. |

---

## Task 3 — Two Code Fixes (`fixes.diff`) & Why These Two

Fixed on branch `fix/rce-and-sqli` of the separate clone (exported as `part4-vulnscan/fixes.diff`):

1. **Unsafe YAML deserialization (`app.py:87`, `requirements.txt:4`):** Replaced `yaml.load(..., Loader=yaml.FullLoader)` with `yaml.safe_load()`, added `yaml.YAMLError` handling + strict per-item type validation (`author`/`text` must be strings), and upgraded `PyYAML==5.3.1` → `PyYAML==6.0.2`.
2. **SQL injection (`app.py:79`):** Replaced `%` string formatting with a parameterized query (`WHERE author LIKE ?`, `(f"%{author}%",)`).

**Why these two code fixes first (and what else must happen outside code):**
- Both #3 (unauthenticated RCE) and #4 (SQLi) are directly exploitable in `app.py` the moment the service goes live, and both can be cleanly fixed inside the app codebase.
- **Cannot be fixed by app code alone (must happen in parallel BEFORE launch):**
  1. **Immediately deactivate/delete `AKIAQ4QUOTESVC7XJK3M`** in IAM and audit CloudTrail for unauthorized use (commit `9452476` leaked it permanently in history).
  2. **Change `.github/workflows/ci.yml` from `pull_request_target` to `pull_request`**, remove AWS role assumption from tests, and scope `quote-service-ci` from `*:*` to exact least-privilege permissions (`StringEquals` on `environment:prod`).
  3. **Remove `COPY .env`**, upgrade `FROM python:3.12-slim` with a non-root `USER`, lock S3 `exports` private, enforce IMDSv2, and close port `5432` before next quarter's Postgres move.

**How verified:** AST syntax check passed (`ast.parse`); parameterized query returned `[]` for `"' OR '1'='1"` and returned Alan Turing for `"Turing"`; `yaml.safe_load` raised `ConstructorError` on `!!python/object/apply:os.system` and accepted a valid quote list.

---

## Task 4 — Release Note to Dev Team (5 Lines, Wed 16 Dec 2026)

1. **Release blocked (must fix before launch next week):** (a) merge `fix/rce-and-sqli` (YAML RCE + SQLi), (b) deactivate leaked IAM key `AKIAQ4QUOTESVC7XJK3M` and check CloudTrail, (c) change `ci.yml` from `pull_request_target` to `pull_request` and remove `*:*` from `quote-service-ci`.
2. **Also fix before launch (small, high-impact):** lock S3 `learnapp-quote-exports` private, set `http_tokens = "required"` (IMDSv2), remove `COPY .env` from `Dockerfile`, and move off EOL `python:3.8` with a non-root user.
3. **Can wait until 31 Dec 2026:** remove unused `paramiko==2.4.0`, bump dev `requests`, add container `HEALTHCHECK`, and bake git SHA at build time instead of calling `git` in `/api/version`.
4. **Can wait until Q1 2027 Postgres migration (before DB goes live):** lock Postgres SG (`5432`) strictly to the app security group (never `0.0.0.0/0`).
5. **No action needed:** `md5` cache key (`app.py:50`), `git rev-parse` (`app.py:61`), and `fake_credentials.json` test fixture are verified false positives.

---

## Task 5 — CI Gate Design (High Signal, Low Noise)

| When It Runs | Scanner | Blocking Threshold |
|---|---|---|
| **Every PR (blocking)** | `gitleaks` (full diff/history) | Any verified/new un-allowlisted secret |
| **Every PR (blocking)** | `semgrep` / SAST (`p/python`, `p/owasp-top-ten`, GitHub Actions `pull_request_target` rule) | `ERROR` / `HIGH`+ findings |
| **Every PR (blocking)** | `checkov` (Terraform + Dockerfile + GHA) | `CRITICAL`/`HIGH` policies (curated baseline — skip noisy ops checks like `CKV_AWS_144` CRR) |
| **Every PR (blocking)** | `trivy fs` / `trivy image` | `CRITICAL` & `HIGH` **with fix available** (`--ignore-unfixed`) |
| **Nightly schedule (non-blocking ticket)** | Full `gitleaks` history, `trivy image` (all severities including unfixed), Checkov advisory checks | Creates security ticket/Slack summary; never breaks daytime PR merges |

- **How developers suppress a false positive (without disabling the gate):** Add a **single-line or fingerprint-scoped** inline allowlist (`# checkov:skip=CKV_...:<reason>`, `# nosemgrep: <rule>`, or `.gitleaks.toml` exact fingerprint) **plus** an expiry date and justification comment. A `CODEOWNERS` rule requires **Security team approval** on any change to allowlist files, CI workflows, or inline skip comments.
