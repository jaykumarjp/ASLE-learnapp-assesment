# Part 3, Task 2 — Target Secret Management Design

## Current State vs Target State

```mermaid
flowchart LR
  subgraph Now["TODAY (Risky & Slow)"]
    DEV1["Dev sends secret in chat"] --> PE["Platform engineer<br/>cluster-admin laptop + --from-literal"]
    PE --> KS1["Hand-created K8s Secret<br/>(no rotation, shared note)"]
    GHA1["GitHub Actions (PR + push)<br/>static gha-deploy key (2023)"] --> IAM1["ecr:* & secretsmanager:* on *"]
  end

  subgraph Target["TARGET (AWS Secrets Manager + ESO + IRSA + OIDC)"]
    SM["AWS Secrets Manager<br/>(KMS CMK + 30d alternating-user RDS rotation)"]
    KMS["AWS KMS CMK<br/>(auto-rotation ON)"]
    ESO["External Secrets Operator<br/>(namespace-scoped SecretStore)"]
    SA["orders-api-sa<br/>(IRSA scoped to exact sub + secret ARN)"]
    POD["orders-api Pods (3x20 pool)<br/>Reloader + readinessProbe + maxUnavailable:0"]
    GHA2["GitHub Actions (main / prod env)<br/>OIDC short-lived token"]
    IAM2["gha-orders-deploy Role<br/>(push orders-api ECR only)"]
    ARGO["Argo CD AppProject: orders<br/>(RBAC + staging/prod split)"]

    KMS --- SM
    SM -->|"GetSecretValue (via IRSA)"| ESO
    SA --- ESO
    ESO -->|"K8s Secret orders-db"| POD
    GHA2 -->|"AssumeRoleWithWebIdentity"| IAM2
    ARGO --> POD
  end
```

## Who Can Read What
| Principal | Can Access | How It Authenticates |
|---|---|---|
| `orders-api` / ESO in `orders` namespace | `prod/orders-api/db*` only (+ `kms:Decrypt` via `secretsmanager`) | IRSA (`orders-api-sa`, exact `:sub` + `:aud`) |
| Rotation Lambda (`orders-db-rotation`) | `prod/orders-api/db*` (`Get/Put/Describe/UpdateSecretVersionStage`) + KMS | Lambda execution role (private VPC subnet) |
| GitHub Actions (`prod` environment) | Push to `ecr:repository/orders-api` only (**no Secrets Manager access**) | GitHub OIDC (`StringEquals` on `repo:learnapp/platform-gitops:environment:prod`) |
| Developers | Staging secrets via PR/console (no prod secret values) | SSO + scoped IAM permission set |
| Platform engineers (break-glass) | Prod secret values (audited in CloudTrail, MFA + time-limited) | AWS IAM Identity Center / SSO (no shared vault notes) |

## Why AWS Secrets Manager + External Secrets Operator (for a 3-Person Team)
- **AWS Secrets Manager + ESO (Chosen):** Managed HA, native KMS integration, native CloudTrail audit trail, built-in RDS alternating-user rotation Lambda templates, and zero extra control-plane servers to patch. A 3-person team only maintains one lightweight Helm controller (ESO) and Terraform modules.
- **Why NOT HashiCorp Vault:** Powerful, but operating HA Vault (Raft/storage, unseal, upgrades, backups, DR drills) is a full-time job that overwhelms a 3-person platform team.
- **Why NOT SOPS + KMS / Sealed Secrets alone:** Good for static encrypted secrets in Git, **but** they do not provide native scheduled rotation, version staging (`AWSCURRENT`/`AWSPENDING`/`AWSPREVIOUS`), or dynamic secret lifecycle — you still have to build rotation yourself.
