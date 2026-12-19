# Part 3, Task 8 — Pull Request Review of `ai-draft/`

**Verdict: REQUEST CHANGES (DO NOT MERGE).** The AI draft validates syntactically and looks clean, but contains **5 merge-blocking security/outage bugs** that break tenant isolation, CI security, and live database uptime.

---

## Blockers (Must Fix Before Merge)

| # | File & Line | Severity | Problem (Attacker / Outage Impact) | Fix |
|---|---|---|---|---|
| 1 | `ai-draft/terraform/main.tf:45-49` | **Critical** | IRSA trust policy checks `:aud` **only** — **missing `:sub` condition!** Any pod/ServiceAccount in **any** namespace in the EKS cluster can assume `orders-api-irsa` and read secrets. | Add `StringEquals` on `${local.eks_issuer}:sub = ["system:serviceaccount:orders:orders-api-sa"]`. |
| 2 | `ai-draft/terraform/main.tf:65` | **Critical** | `orders_api_read` allows `GetSecretValue` on **`secret:prod/*`**, not `prod/orders-api/db`. Combined with #1, **every** prod secret in the account (payments, auth, etc.) is exposed. | Restrict `Resource` to `[aws_secretsmanager_secret.orders_db.arn]` (and add `kms:ViaService = secretsmanager.eu-west-1.amazonaws.com` on `kms:Decrypt`). |
| 3 | `ai-draft/terraform/main.tf:97-99` | **Critical** | GitHub OIDC trust uses **`StringLike`** with `repo:learnapp/platform-gitops:*`. Any unreviewed branch, tag, or PR workflow run can assume the production `gha-deploy` role and push prod images. | Change to `StringEquals` on `repo:learnapp/platform-gitops:environment:prod` (with GitHub required reviewers). |
| 4 | `ai-draft/k8s/external-secrets.yaml:2-15` | **High** | Uses a cluster-wide **`ClusterSecretStore`** referencing the central `external-secrets` controller SA. Any namespace can create an `ExternalSecret` referencing it and pull `orders-api`'s secrets (bypasses per-namespace IRSA). | Replace with a namespace-scoped **`SecretStore`** in `orders` using `orders-api-sa`. |
| 5 | `ai-draft/ROTATION.md:3-5` | **High (Outage)** | Recommends **single-user** RDS rotation, **`refreshInterval: 1h`**, and broad **`reloader.stakater.com/auto: "true"`**. Because `orders-api` runs 3×20 long-lived pools and reads `DB_PASSWORD` once at start without retry, single-user rotation **immediately breaks active/new connections**; `auto: "true"` restarts pods on *any* ConfigMap/Secret change; and restoring `AWSPREVIOUS` in Secrets Manager does **not** revert the password in Postgres! | Switch to **alternating-users (two-user)** rotation (`orders_app_a` / `orders_app_b`, identical grants), tighten `refreshInterval` to `5m`–`15m`, use targeted `secret.reloader.stakater.com/reload: "orders-db"`, add `maxSurge: 1` + `maxUnavailable: 0` + DB-checking `/readyz` + `PodDisruptionBudget`, and test `rotate-secret` in staging before enabling in prod. |

*(Additional minor fixes: `ai-draft/terraform/main.tf` omitted `aws_secretsmanager_secret_rotation`, `kms:ViaService` condition, and duplicated an account-level `aws_iam_openid_connect_provider` inside a per-service stack.)*

```diff
- Condition = { StringEquals = { "${local.eks_issuer}:aud" = "sts.amazonaws.com" } }
+ Condition = {
+   StringEquals = {
+     "${local.eks_issuer}:aud" = "sts.amazonaws.com"
+     "${local.eks_issuer}:sub" = "system:serviceaccount:orders:orders-api-sa"
+   }
+ }

- Resource = "arn:aws:secretsmanager:eu-west-1:${local.account_id}:secret:prod/*"
+ Resource = aws_secretsmanager_secret.orders_db.arn

- StringLike = { "token.actions.githubusercontent.com:sub" = "repo:${local.github_repo}:*" }
+ StringEquals = { "token.actions.githubusercontent.com:sub" = "repo:${local.github_repo}:environment:prod" }
```

---

## Looks Suspicious — Actually Fine (Don't Waste Time "Fixing" These)

1. **`aws_kms_key.orders` root statement (`kms:*`, `Resource: "*"`, `Principal: :root`, lines 18–24):** Standard AWS KMS best practice — without it, IAM policies in the same account cannot grant key access and you risk locking yourself out of administering the key.
2. **`enable_key_rotation = true` (line 13):** Good practice; AWS automatically rotates symmetric CMK backing material annually with zero downtime.
3. **`ecr:GetAuthorizationToken` with `Resource: "*"` (lines 115–116):** Required by AWS IAM — `GetAuthorizationToken` does not support resource-level permissions.
4. **`thumbprint_list` on GitHub OIDC provider (line 80):** Harmless; AWS validates GitHub's token endpoint against its trusted root CA store, though keeping the attribute keeps older Terraform versions valid.
5. **`maxUnavailable: 0` during rolling update (`ROTATION.md:6`):** Correct pattern — as long as `maxSurge >= 1`, `/readyz` tests DB connectivity, and alternating-users rotation is used.

---

## One-Line Process Change for Team AI Use
**Never open a PR from raw AI-generated IAM/security config: require a human author to run Checkov/policy checks AND sign off a 4-line checklist (`:sub` exact match, no secret wildcards, namespace-scoped stores, rotation matches app reload behavior) before requesting review.**
