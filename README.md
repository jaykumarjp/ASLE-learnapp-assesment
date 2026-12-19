# learnapp — Security Engineer Take-Home Submission

End-to-end security assessment, incident response, secret management, vulnerability triage, and platform security design for `learnapp` (all domains, IPs, accounts, keys, and logs are fictional).

## Where to Look First

1. **`part1-cloudflare/FINDINGS.md` & `zone.tf`** — Caught active `cache.php` webshell (`blog-01`), API WAF skip enabling SQLi, 4 account takeovers via low-rate stuffing, 130 enumerated vouchers, and 2 false positives hurting real users (Android `okhttp/4.12.0` + German school NAT).
2. **`part2-incident/INCIDENT.md` & `detection.sql`** — Uncovered **4 exfiltrated EU/UK PII files** and the attacker's **hidden persistence key `AKIAI44QH8DHBEXAMPLE`**; zero-outage containment plan protects the `02:00 UTC` job while meeting the 72h GDPR clock.
3. **`part3-secrets/terraform/`, `k8s/`, `ROTATION.md` & `AI-REVIEW.md`** — Least-privilege Secrets Manager + IRSA + GitHub OIDC + alternating-users RDS rotation, plus a PR review catching 5 merge-blocking bugs in `ai-draft/`.
4. **`part4-vulnscan/SCAN.md` & `fixes.diff`** — Unified triage table (including findings Checkov missed like `pull_request_target` + history key!) and verified fixes for YAML RCE and SQLi.
5. **`part5-design/DESIGN.md`** — Full platform diagram, Top 5 risks reusing Parts 1–4, 6-month SOC 2 / ISO 27001 plan within $40k budget.

## What Was Done in Each Part

| Part | Key Deliverables |
|---|---|
| Setup | `README.md`, `AI-USAGE.md`, `.github/workflows/checks.yml`, `scripts/check.sh` |
| 1 — Cloudflare & Network | `FINDINGS.md`, `zone.tf` (14/20 custom rules, 2/2 RL rules), `network/alb-sg.tf`, `NETWORK.md`, `ROLLOUT.md` |
| 2 — Incident Response | `INCIDENT.md` (full 40-event UTC timeline, containment, 5-line manager note), `detection.sql` |
| 3 — Secrets & Guardrails | `FINDINGS.md`, `DESIGN.md`, `terraform/`, `k8s/`, `ROTATION.md`, `PLAN.md`, `DEV-GUIDE.md`, `argocd/`, `ci/` (+ `README.md`), `AI-REVIEW.md` |
| 4 — Vuln Scan & Fix | `SCAN.md`, `fixes.diff` (`main..fix/rce-and-sqli` from separate clone) |
| 5 — Platform Design | `DESIGN.md` (≤900 words, 1 Mermaid diagram) |

## What Was Excluded, Cut, or Assumed

- **Raw reference files intentionally omitted** per assignment instructions: `http-requests.jsonl`, `cloudtrail.jsonl`, `leaked-commit.diff`, `platform-gitops/`, `ai-draft/`, `quote-service.bundle` (and its clone), and the assignment PDF.
- **Fictional key IDs:** Only fictional key **IDs** (zero secret values) are referenced in write-ups; `.gitleaks.toml` allowlists those exact 4 strings (no folder allowlists, scan fully enabled).
- **Part 4 scanner note:** Docker (`trivy image`) was skipped (requires Admin + reboot for WSL2) and worked statically from `Dockerfile`. Scans used `checkov 3.4.15`, `detect-secrets 1.5.55`, `git` history, `pip-audit 2.10.1`, `bandit 1.9.4`, and manual review (AI assisted FPA).
- **No `terraform apply` executed:** All Terraform is validated statically (`terraform fmt -check` and `terraform validate`). In `part3-secrets/terraform/`, `rotation_lambda_arn` and `github_oidc_provider_arn` are parameterized inputs pointing to shared account resources.

## Running Automated Checks Locally

```bash
bash scripts/check.sh
```
