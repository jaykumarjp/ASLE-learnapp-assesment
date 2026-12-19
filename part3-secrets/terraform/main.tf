# Part 3, Task 3: Least-privilege secret management template for orders-api.
# Validated with `terraform validate` (aws provider ~> 5.0). Nothing is applied.
#
# Key security properties:
# 1. Dedicated KMS CMK with automatic rotation and root-delegated key policy (IAM policies govern day-to-day access).
# 2. Secrets Manager secret encrypted with CMK, strictly scoped resource ARNs (never prod/*).
# 3. IRSA role pinned by BOTH :aud AND :sub (system:serviceaccount:orders:orders-api-sa) — zero cross-namespace theft.
# 4. kms:Decrypt conditioned on kms:ViaService = secretsmanager.eu-west-1.amazonaws.com.
# 5. GitHub OIDC role pinned with StringEquals to environment:prod (never repo:* or PR branches) with ECR push only (NO Secrets Manager access).
# 6. Alternating-users (multi-user) RDS PostgreSQL rotation wired for zero-downtime 3x20 connection-pool cutover.

locals {
  secret_name = "prod/orders-api/db"
  ecr_repo    = "arn:aws:ecr:${var.region}:${var.account_id}:repository/orders-api"
}

# ---------------------------------------------------------------------------
# 1. KMS CMK (one per service/domain) + automatic annual key rotation
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "orders_kms" {
  # Required baseline: delegates access control to IAM policies within this AWS account
  # and prevents locking out the account root from administering the key.
  statement {
    sid       = "EnableIAMUserPermissions"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account_id}:root"]
    }
  }
}

resource "aws_kms_key" "orders" {
  description             = "CMK encrypting prod/orders-api secrets"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.orders_kms.json

  tags = {
    Service     = "orders-api"
    Environment = "prod"
    ManagedBy   = "terraform"
  }
}

resource "aws_kms_alias" "orders" {
  name          = "alias/orders-api-secrets"
  target_key_id = aws_kms_key.orders.key_id
}

# ---------------------------------------------------------------------------
# 2. Secrets Manager secret + 30-day rotation (PostgreSQL alternating-users)
# ---------------------------------------------------------------------------
resource "aws_secretsmanager_secret" "orders_db" {
  name                    = local.secret_name
  description             = "RDS PostgreSQL (${var.rds_instance_identifier}) credentials for orders-api (multi-user rotation)"
  kms_key_id              = aws_kms_key.orders.arn
  recovery_window_in_days = 30

  tags = {
    Service     = "orders-api"
    Environment = "prod"
    ManagedBy   = "terraform"
  }
}

# Note: Before enabling in prod, store initial JSON payload containing:
#   engine, host, port, dbname, username, password, masterarn (for alternating-users Lambda)
# and ensure rotation Lambda runs in private VPC subnets able to reach orders-db:5432.
resource "aws_secretsmanager_secret_rotation" "orders_db" {
  secret_id           = aws_secretsmanager_secret.orders_db.id
  rotation_lambda_arn = var.rotation_lambda_arn

  rotation_rules {
    # Rotate every 30 days (avoid conflicting weekly cron expression — AWS runs schedule_expression
    # literally, so a Sunday cron would rotate every 7 days instead of every 30 days).
    automatically_after_days = var.rotation_days
    duration                 = "2h"
  }
}

# Explicit resource policy: deny unencrypted transport (defense in depth).
data "aws_iam_policy_document" "orders_secret_resource_policy" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["secretsmanager:*"]
    resources = ["*"]

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_secretsmanager_secret_policy" "orders_db" {
  secret_arn = aws_secretsmanager_secret.orders_db.arn
  policy     = data.aws_iam_policy_document.orders_secret_resource_policy.json
}

# ---------------------------------------------------------------------------
# 3. IRSA role for orders-api namespace SecretStore / pods (least privilege)
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "orders_api_trust" {
  statement {
    sid     = "AllowOrdersApiServiceAccountOnly"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [var.eks_oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer}:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Critical: pins EXACT namespace and ServiceAccount (missing in ai-draft!).
    condition {
      test     = "StringEquals"
      variable = "${var.eks_oidc_issuer}:sub"
      values   = ["system:serviceaccount:${var.service_namespace}:${var.service_account_name}"]
    }
  }
}

resource "aws_iam_role" "orders_api" {
  name                 = "orders-api-irsa"
  assume_role_policy   = data.aws_iam_policy_document.orders_api_trust.json
  max_session_duration = 3600

  tags = {
    Service     = "orders-api"
    Environment = "prod"
    ManagedBy   = "terraform"
  }
}

data "aws_iam_policy_document" "orders_api_read" {
  statement {
    sid       = "ReadOnlyOrdersDbSecret"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = [aws_secretsmanager_secret.orders_db.arn]
  }

  statement {
    sid       = "DecryptOrdersKeyViaSecretsManagerOnly"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.orders.arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["secretsmanager.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "orders_api_read" {
  name   = "read-orders-db-secret"
  role   = aws_iam_role.orders_api.id
  policy = data.aws_iam_policy_document.orders_api_read.json
}

# ---------------------------------------------------------------------------
# 4. GitHub Actions OIDC deploy role (no static keys, NO Secrets Manager access)
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "gha_deploy_trust" {
  statement {
    sid     = "AllowGitHubProdEnvironmentOnly"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [var.github_oidc_provider_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Exact match to protected GitHub Environment `prod` (required reviewers enabled).
    # Blocks PRs, forks, feature branches, and unapproved runs from assuming the role.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repo}:environment:prod"]
    }
  }
}

resource "aws_iam_role" "gha_deploy" {
  name                 = "gha-orders-api-deploy"
  assume_role_policy   = data.aws_iam_policy_document.gha_deploy_trust.json
  max_session_duration = 3600

  tags = {
    Service     = "orders-api"
    Environment = "prod"
    ManagedBy   = "terraform"
  }
}

data "aws_iam_policy_document" "gha_deploy" {
  # ecr:GetAuthorizationToken does not support resource-level permissions in AWS IAM.
  statement {
    sid       = "EcrLogin"
    effect    = "Allow"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }

  statement {
    sid    = "PushOrdersApiImageOnly"
    effect = "Allow"
    actions = [
      "ecr:BatchCheckLayerAvailability",
      "ecr:BatchGetImage",
      "ecr:CompleteLayerUpload",
      "ecr:InitiateLayerUpload",
      "ecr:PutImage",
      "ecr:UploadLayerPart",
    ]
    resources = [local.ecr_repo]
  }
}

resource "aws_iam_role_policy" "gha_deploy" {
  name   = "push-orders-api-ecr"
  role   = aws_iam_role.gha_deploy.id
  policy = data.aws_iam_policy_document.gha_deploy.json
}

output "orders_db_secret_arn" {
  value = aws_secretsmanager_secret.orders_db.arn
}

output "orders_api_irsa_role_arn" {
  value = aws_iam_role.orders_api.arn
}

output "gha_deploy_role_arn" {
  value = aws_iam_role.gha_deploy.arn
}
