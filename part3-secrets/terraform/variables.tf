variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "account_id" {
  type    = string
  default = "111122223333"
}

variable "eks_oidc_provider_arn" {
  description = "ARN of the IAM OIDC provider of the EKS cluster"
  type        = string
  default     = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "eks_oidc_issuer" {
  description = "EKS OIDC issuer host/path, without https://"
  type        = string
  default     = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
}

variable "github_repo" {
  type    = string
  default = "learnapp/platform-gitops"
}

variable "rds_instance_identifier" {
  type    = string
  default = "orders-db"
}

variable "service_namespace" {
  type    = string
  default = "orders"
}

variable "service_account_name" {
  type    = string
  default = "orders-api-sa"
}

variable "rotation_lambda_arn" {
  description = "ARN of the AWS-managed Secrets Manager PostgreSQL alternating-users rotation Lambda (deployed via SAR in private VPC subnets)."
  type        = string
  default     = "arn:aws:lambda:eu-west-1:111122223333:function:secretsmanager-rds-postgres-multiuser"
}

variable "rotation_days" {
  type    = number
  default = 30
}

variable "github_oidc_provider_arn" {
  description = "Existing account-level GitHub OIDC provider ARN (created once per AWS account, passed in to avoid duplicate-provider errors across services)."
  type        = string
  default     = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
}
