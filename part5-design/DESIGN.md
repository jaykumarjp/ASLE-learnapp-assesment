# Part 5 — Platform Security Design (`learnapp`)

> **Constraints:** 1 security engineer + 3 part-time platform engineers · ~$40k/yr budget · compliance platform already paid · **SOC 2 Type II starts in 6 months** · **ISO/IEC 27001 due in 12 months**.

## 1. Target Architecture & Trust Boundaries

```mermaid
flowchart TB
  subgraph TB1["TB1: Staff Identity"]
    GW["Google Workspace SSO + MFA"]
    BG["Break-Glass Admin (FIDO2)"]
  end

  subgraph TB2["TB2: Delivery Path"]
    GH["GitHub (Branch Protect + Push Protect)"]
    CI["CI (no AWS creds): gitleaks/Trivy/Semgrep/Checkov"]
    OIDC["GitHub OIDC (env:prod)"]
    ECR["ECR (immutable tags)"]
    ARGO["Argo CD (AppProjects + RBAC)"]
  end

  subgraph TB3["TB3: Edge & Runtime (eu-west-1)"]
    CF["Cloudflare Pro (WAF + Strict TLS) + Access"]
    ALB["ALB (CF IPs + mTLS only)"]
    EKS["EKS (IRSA, NetworkPolicy, non-root, IMDSv2)"]
    DATA["RDS (KMS, 2-user rot) + S3 (private, KMS)"]
    SM["Secrets Manager + KMS + ESO"]
    WP["WP EC2 (private, Tunnel + SSM)"]
  end

  subgraph TB4["TB4: Logging, Detection & Evidence"]
    LOG["CloudTrail + EKS Audit + Flow + CF Logs"]
    DET["GuardDuty + SecHub + Athena -> PagerDuty"]
    COMP["Compliance Platform (SOC 2 / ISO)"]
  end

  GW --> GH & CF & ARGO
  GW -.->|"Identity Center"| EKS
  BG -.-> EKS
  GH --> CI --> OIDC --> ECR --> ARGO --> EKS
  CF --> ALB --> EKS --> DATA
  CF -->|"Tunnel"| WP
  SM -->|"IRSA"| EKS
  EKS & DATA & SM & GH & CF --> LOG --> DET
  LOG & GH & GW --> COMP
```

## 2. Top 5 Risks Today (Ranked, Reusing Parts 1–4)

| # | Risk | Evidence (Parts 1–4) | Control |
|---|---|---|---|
| **1** | **Account/data takeover via static or leaked AWS keys** | `svc-report-export` public push + backdoor key `AKIAI44QH8DHBEXAMPLE` + EU/UK PII exfil (P2); `quote-service` history key (P4); `gha-deploy` 2023 key (P3). | Keyless IAM roles/IRSA/OIDC; remove `CreateAccessKey` baseline; push protection + routed alerts. |
| **2** | **CI/CD & GitOps privilege escalation** | `pull_request_target` + `*:*` role (P4); `gha-deploy` `secretsmanager:*` (P3); Argo CD `default` project (P3); plaintext `PSP_LIVE_KEY` (P3). | Protected `prod` Environment + scoped OIDC; Argo CD `AppProject`/RBAC; blocking PR gates. |
| **3** | **Exposed & compromised edge/origins** | Active `cache.php` webshell + SSH `0.0.0.0/0` (P1); raw ALB bypass (P1); API WAF skip enabling SQLi (P1); no-MFA `admin-tool` (P1). | Rebuild `wp-blog` behind Tunnel + SSM; ALB CF-only + mTLS; drop API skip; CF Access SSO/MFA. |
| **4** | **App/API bugs & secrets in plaintext/URLs** | YAML RCE & SQLi in `quote-service` (P4); 130 enumerated vouchers & 4 stuffed logins (P1); JWTs in query strings (P1); public S3 & open `5432` (P4). | SAST/IaC gates; parameterized SQL; auth + high-entropy vouchers + Turnstile; `Authorization` headers; S3/RDS lockdown. |
| **5** | **Unmonitored alerts & audit blind spots** | Unread secret-scanning mailbox (P2); no `CreateAccessKey`/PII export alert (P2); no secret inventory/rotation (P3). | GuardDuty, Security Hub, CloudTrail data events, Athena/EventBridge → PagerDuty, automated compliance evidence. |

## 3. Three-Phase Plan (Months 0–6) & Ownership

| Phase | Ships & Owner (**me** / **with platform** / **hand-off**) | Auditor Evidence | Deferred (Why) |
|---|---|---|---|
| **0–2 mo** | • Rotate exposed/static keys (**me**)<br>• Rebuild `wp-blog`, CF WAF fixes, CF Access (**with platform**)<br>• ALB CF-only + mTLS + SSM (**with platform**)<br>• Push protection, routed alerts, PR gates (**me**)<br>• SSO+MFA, CloudTrail/GuardDuty/SecHub (**with platform**) | Rotation tickets, WAF/SG diffs, immutable logs, SSO configs, live alert test. | Custom SIEM/SOAR (too heavy for 1+3 team & $40k budget). |
| **2–4 mo** | • Secrets Manager + ESO + IRSA + 2-user RDS rotation across 25 services (**with platform**)<br>• Argo CD `AppProject`/RBAC + OIDC (**me**)<br>• App fixes: SQLi, header JWTs, vouchers, Turnstile (**hand-off:** product devs)<br>• Baseline S3/RDS/IMDSv2 module (**me**) | 100% secret inventory + rotation proof, RBAC configs, PR approval history. | Multi-region active-active & service mesh (not needed for SOC 2 yet). |
| **4–6 mo** | • Wire AWS/GitHub/Workspace to paid compliance tool (**me**)<br>• IR plan + 1 tabletop using P2 scenario (**me**)<br>• Quarterly access reviews (**me**)<br>• Annual external pen test (**hand-off:** external firm) | Continuous control dashboard, tabletop report, signed access reviews, pen-test report. | ISO 27001 internal audit & SoA polish (Months 7–11). |

**Budget (~$40k/yr):** External pen test (~$22k), GitHub/scanner add-ons (~$10k), AWS GuardDuty/CloudTrail/Secrets Manager (~$8k). Open-source scanners + CF Free Zero Trust + paid compliance tool avoid overlap.

**First 30 days (my hands):** (1) Rotate 4 exposed/static keys, (2) ship P1 WAF fixes + CF Access, (3) turn on push protection, alert routing & PR gates, (4) enable CloudTrail/GuardDuty + `detection.sql`, (5) merge `orders-api` TF + ESO pilot.

## 4. Two Friction Controls Made Cheap

1. **Pre-merge security gates:** *Friction:* noisy failures blocking urgent PRs. *Fix:* fail only on **new, fixable `HIGH/CRITICAL`** issues (<3 min CI); nightly runs track backlog; single-line expiring suppressions require `CODEOWNERS` review.
2. **No secrets in Git/chat + SSO/MFA:** *Friction:* 2-day tickets pushed devs to hardcode `PSP_LIVE_KEY`. *Fix:* **3-step self-service Terraform module (`DEV-GUIDE.md`)** cuts adding a secret to <1 hour with zero ticket; automated rotation handles DB passwords invisibly; Workspace passkeys cut SSO friction.
