# Part 4 — Vulnerability Scan, Triage & Fix (`quote-service`)

> **Environment & AI note:** Docker was skipped (`Virtual Machine Platform` / WSL2 requires Admin + reboot; per `CONTEXT.md`, we worked statically from `Dockerfile`). **AI was used to accelerate FPA (false-positive analysis)** and organize the merged results; every TP/FP verdict, severity, and fix was verified against the source files and real tool outputs.

---

## 1. Scanners Run (Exact Commands & Versions)

| Type | Tool & Version | Exact Command |
|---|---|---|
| Secrets (files) | `detect-secrets 1.5.55` | `python -m detect_secrets scan --all-files` |
| Secrets (Git history) | `git 2.56.0.windows.4` | `git log --all -p -S "AKIA" --oneline` |
| IaC / Docker / CI / Secrets | `checkov 3.4.15` | `python -m checkov.main -d . --framework terraform,dockerfile,github_actions,secrets -o json` |
| SCA (Prod & Dev deps) | `pip-audit 2.10.1` | `python -m pip_audit -r requirements.txt -f json` & `requirements-dev.txt` |
| SAST (Python) | `bandit 1.9.4` | `python -m bandit -r . -x ./tests -f json` |

*(No raw output dumped. Also did not build/scan a live OS image with `trivy image` — see Environment note above.)*

---

## 2. Unified Triage Table (Merged, Deduplicated, FPA Complete)

| # | Finding | Where | Tool(s) / Raw Sev | Verdict | Context Sev | Why / Recommendation |
|---|---|---|---|---|---|---|
| 1 | **`pull_request_target` + PR checkout + admin OIDC role (`*:*`)** | `.github/workflows/ci.yml:3,16,19`, `infra/main.tf:107-130` | **Manual only** *(Checkov GHA: 20/20 passed!)* + Checkov IAM (`CKV_AWS_62/63/286-290/355`, `CKV2_AWS_40`) | **True Positive** | **Critical** | Fork PR runs untrusted `pytest` with full AWS admin (`repo:learnapp/*`). Switch to `pull_request`, drop AWS creds from test job, scope IAM to least privilege + `environment:prod`. |
| 2 | **Hardcoded AWS key in Git history** (`AKIAQ4QUOTESVC7XJK3M`, commit `9452476`) | `config.py` (git history) | `git log -S AKIA` *(Checkov & `detect-secrets` missed it!)* | **True Positive** | **Critical** | Deleting in `e4bba21` did **not** revoke it. **Revoke/rotate in IAM first → inspect CloudTrail for unauthorized use → remove from Git history second.** Close ticket with comment. |
| 3 | **Unsafe YAML deserialization (RCE)** (`FullLoader`, `PyYAML==5.3.1`) | `app.py:87`, `requirements.txt:4` | `bandit` (`B506` Med/High), `pip-audit` (`PYSEC-2021-142`) | **True Positive** | **Critical** | Unauthenticated `POST /api/quotes/import` allows RCE (CVE-2020-14343). **Fixed in `fixes.diff`** (`yaml.safe_load()` + type checks + `PyYAML==6.0.2`). |
| 4 | **SQL injection in search** (`LIKE '%%%s%%' % author`) | `app.py:79` | `bandit` (`B608` Med/Low) | **True Positive** | **High** | Direct string interpolation enables SQLite SQLi today and Postgres SQLi next quarter. **Fixed in `fixes.diff`** (parameterized `?` query). |
| 5 | **Public S3 bucket (`Principal: "*"`) + missing Public Block/KMS/Versioning/Logs** | `infra/main.tf:28-44` | `checkov` (`CKV_AWS_70`, `CKV2_AWS_6`, `CKV_AWS_145/21/18`) | **True Positive** | **High** | Exposes all exported CSVs publicly without encryption, versioning, or logging. Lock bucket private + enable Public Access Block, KMS, versioning, logs. |
| 6 | **EC2 allows IMDSv1 (`http_tokens = "optional"`) & shares DB SG** | `infra/main.tf:73-78` | `checkov` (`CKV_AWS_79`, `CKV2_AWS_41`) | **True Positive** | **High** | Any RCE/SSRF can hit `169.254.169.254` without IMDSv2 token. Set `http_tokens = "required"`, attach dedicated least-privilege EC2 role, separate app vs DB SGs. |
| 7 | **EOL `python:3.8`, runs as `root`, `COPY .env /app/.env`** | `Dockerfile:1,7,10` | `checkov` (`CKV_DOCKER_3`) + **Manual** *(EOL & `.env` missed!)* | **True Positive** | **High** | Python 3.8 EOL Oct 2024; `COPY .env` bakes secrets into image layer; runs as root. Switch to `python:3.12-slim`, drop `COPY .env`, add non-root `USER`, scan image in CD. |
| 8 | **Postgres port `5432` open to `0.0.0.0/0`** | `infra/main.tf:53-59` | **Manual only** *(Checkov missed 5432 ingress!)* | **True Positive** | **Medium** *(High in Q1)* | SQLite is used today, so not live yet — **must** restrict ingress strictly to the app SG before Q1 Postgres migration. |
| 9 | **Prod dep CVEs: `flask==3.0.3` (2) & `werkzeug==3.0.6` (7)** | `requirements.txt:1-2` | `pip-audit 2.10.1` | **True Positive** | **Medium** | Shipped in production container. Upgrade cleanly to `Flask>=3.1.3` and `Werkzeug>=3.1.9` (check advisory applicability before launch). |
| 10 | **Unused prod dep `paramiko==2.4.0` (5 CVEs)** | `requirements.txt:5` | `pip-audit 2.10.1` | **True Positive (Unreachable)** | **Low** | Vulnerable library, but **not imported** in `app.py`. Best fix: remove unused dependency. |
| 11 | **Dev-only CVEs: `pytest==7.4.0` (2), `requests==2.19.1` (10), `idna==2.7` (4), `urllib3==1.23` (23)** | `requirements-dev.txt` | `pip-audit 2.10.1` | **True Positive (Non-Prod)** | **Low** | 39 CVEs, **not installed** in the production Docker image (`Dockerfile` installs `requirements.txt` only). Bump in backlog to protect CI runners. |
| 12 | **Ops hardening (`HEALTHCHECK`, detailed monitoring, EBS opt, S3 CRR/events)** | `Dockerfile`, `infra/main.tf` | `checkov` (`CKV_DOCKER_2`, `CKV_AWS_126/135/144`, `CKV2_AWS_61/62`) | **Noise / Low** | **Low** | Good operational defaults, not release blockers for a small single-region service. |
| 13 | **MD5 in `cache_key()`** *(Bandit rated **`HIGH/HIGH`**!)* | `app.py:50` | `bandit` (`B324`) | **False Positive** | **Info** | Classic severity inversion: non-secret in-memory cache key only. Add `usedforsecurity=False` and close as FP. |
| 14 | **`subprocess.run(["git","rev-parse","--short","HEAD"])`** | `app.py:5,61` | `bandit` (`B404/B607/B603`) | **False Positive** | **Info** | Fixed argv list, `shell=False`, zero user input. (Ops note: bake SHA at build time if `.git` is excluded from container.) |
| 15 | **`app.run(host="0.0.0.0")`** | `app.py:103` | `bandit` (`B104` Med/Med) | **False Positive** | **Info** | Production Dockerfile launches `gunicorn`; `__main__` never runs in prod. |
| 16 | **Test fixture `AKIAZ7FIXTURE5TESTX2`** | `tests/fixtures/fake_credentials.json:2-3` | `checkov` (`CKV_SECRET_2/6`), `detect-secrets` | **False Positive** | **Info** | All secrets triage as **Critical**; verified synthetic fixture used only in unit test. Close with FP comment & exact fingerprint allowlist. |
| 17 | **`http_tokens = "optional"` & GitHub OIDC thumbprint** | `infra/main.tf:77,94` | `detect-secrets` | **False Positive** | **Info** | Keyword collision (real IMDSv1 bug tracked as #6) and GitHub's public TLS CA fingerprint. Close with FP comment. |

---

## 3. Two Code Fixes (`fixes.diff`) & Why These Two

Fixed on branch `fix/rce-and-sqli` in the separate clone (`git diff main..fix/rce-and-sqli` → `part4-vulnscan/fixes.diff`):

1. **Unsafe YAML deserialization (`app.py:87`, `requirements.txt:4`):** `yaml.load(..., Loader=yaml.FullLoader)` → `yaml.safe_load()` + `YAMLError` handling + strict string-type checks + `PyYAML==6.0.2`.
2. **SQL injection (`app.py:79`):** `%` formatting → parameterized query (`WHERE author LIKE ?`, `(f"%{author}%",)`).

**Why these two & what else must happen outside app code:**
- Per `CONTEXT.md`, we fixed the 2 most serious directly exploitable bugs inside `app.py` (unauthenticated RCE + SQLi).
- **Mandatory non-code actions before launch (in order):**
  1. **Secret #2 (`AKIAQ4QUOTESVC7XJK3M`):** **Revoke/deactivate in IAM → audit CloudTrail for any unauthorized access/incident → scrub from Git history** (never rewrite history before revoking!).
  2. **CI/IAM (#1):** Switch `ci.yml` from `pull_request_target` to `pull_request`, drop AWS creds from test jobs, and scope `quote-service-ci` off `*:*`.
  3. **Infra/Docker (#5, #6, #7):** Lock S3 `exports` private, enforce IMDSv2, upgrade `python:3.12-slim`, drop `COPY .env`, add non-root `USER`, and bump `Flask`/`Werkzeug`.

**Verification:** `ast.parse` syntax check passed; parameterized SQLi test (`"' OR '1'='1"`) returned `[]` and `"Turing"` matched 1 row; `yaml.safe_load` rejected `!!python/object/apply:os.system` (`ConstructorError`) and parsed valid quote YAML.

---

## 4. Release Note to Dev Team (5 Lines — Wed 16 Dec 2026)

1. **Blocks launch next week:** Merge `fix/rce-and-sqli` (YAML RCE + SQLi), deactivate leaked key `AKIAQ4QUOTESVC7XJK3M` + check CloudTrail (then scrub history), and fix `ci.yml` (`pull_request_target` → `pull_request` + drop `*:*` role).
2. **Also fix before launch:** Lock S3 `learnapp-quote-exports` private, enforce IMDSv2, switch `Dockerfile` to `python:3.12-slim` + non-root `USER` + drop `COPY .env`, and bump `Flask>=3.1.3` / `Werkzeug>=3.1.9`.
3. **Can wait until 31 Dec 2026:** Remove unused `paramiko==2.4.0`, update dev-only deps (`pytest`, `requests`, `urllib3`, `idna`), add `HEALTHCHECK`, and bake git SHA at build time.
4. **Can wait until Q1 2027 Postgres migration (before DB goes live):** Restrict Postgres SG (`5432`) strictly to the app SG (never `0.0.0.0/0`).
5. **Closed as False Positive (no code change blocking launch):** `md5` cache key (`B324`), `git rev-parse` (`B404/B603/B607`), `app.run` (`B104`), `fake_credentials.json`, and `detect-secrets` hits on `http_tokens`/thumbprint.

---

## 5. Target Pre-CI / CI / CD Security Gate

| Stage | Controls | Blocking Threshold & Rule |
|---|---|---|
| **Pre-CI** | **GitHub Push Protection** + local pre-commit secret hook | Blocks secrets before they ever enter Git history. |
| **CI (every PR)** | **SAST** (Bandit/Semgrep), **SCA** (`pip-audit`/Trivy), **IaC** (Checkov + `pull_request_target` rule) | **Block merge on any `Critical`** (and fixable `High` in prod paths). **All secrets = `Critical`:** must be closed with a comment stating **False Positive** or **Revoked (+ CloudTrail checked → history scrubbed)**. |
| **CD (build & staging)** | **Container image scan** (`trivy image`) + **DAST** (OWASP ZAP baseline on staging) | Block prod promotion on fixable `Critical`/`High` image CVEs or critical DAST findings (SQLi/RCE/auth). |
| **Nightly schedule** | Full history secret scan, dev deps, non-blocking ops/hardening checks | Files backlog tickets; never blocks daytime PRs. |

- **Suppressing false positives safely:** Use exact line/fingerprint allowlists only (`# nosec`, `# checkov:skip=ID:<reason>`, exact `.gitleaks.toml` fingerprint) with a **reason comment + expiry date** — never disable a scanner or allowlist a folder. Require **Security team `CODEOWNERS` approval** on any suppression or workflow change.
