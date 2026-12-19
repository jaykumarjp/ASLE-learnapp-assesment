# Target hardened security groups & origin lock (validate-only; nothing is applied).
# AWS provider ~> 5.0 and Cloudflare provider ~> 4.52.
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

variable "vpc_id" {
  type    = string
  default = "vpc-0abc1234def567890"
}

variable "zone_id" {
  type    = string
  default = "0123456789abcdef0123456789abcdef"
}

variable "enable_cloudflare_only_ingress" {
  description = "Staged rollout switch: keep false until ALB logs confirm zero legitimate direct traffic (e.g. QA builds)."
  type        = bool
  default     = true
}

data "cloudflare_ip_ranges" "this" {}

# 1. Enforce Full (strict) TLS and Authenticated Origin Pulls (mTLS) between Cloudflare and origins.
resource "cloudflare_zone_settings_override" "tls" {
  zone_id = var.zone_id
  settings {
    ssl                      = "strict"
    min_tls_version          = "1.2"
    always_use_https         = "on"
    tls_1_3                  = "on"
    automatic_https_rewrites = "on"
  }
}

resource "cloudflare_authenticated_origin_pulls" "this" {
  zone_id = var.zone_id
  enabled = true
}

# 2. Public ALB: accept HTTPS ONLY from Cloudflare IPv4/IPv6 ranges (no 0.0.0.0/0).
# Combined with ALB mTLS trust store (Cloudflare Authenticated Origin Pull CA) to prevent other Cloudflare tenants spoofing origins.
resource "aws_security_group" "alb_public" {
  name        = "alb-public"
  description = "ALB accepting HTTPS from Cloudflare edge only"
  vpc_id      = var.vpc_id

  ingress {
    description      = "HTTPS from Cloudflare IPv4"
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    cidr_blocks      = var.enable_cloudflare_only_ingress ? data.cloudflare_ip_ranges.this.ipv4_cidr_blocks : ["0.0.0.0/0"]
    ipv6_cidr_blocks = var.enable_cloudflare_only_ingress ? data.cloudflare_ip_ranges.this.ipv6_cidr_blocks : []
  }

  egress {
    description = "Outbound to VPC/EKS targets"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

# 3. WordPress marketing blog (rebuilt clean EC2 behind Cloudflare Tunnel - cloudflared).
# ZERO public inbound ports (no 80, no 443, no 22). Staff/agency access via AWS SSM Session Manager only.
resource "aws_security_group" "wp_blog" {
  name        = "wp-blog"
  description = "WordPress EC2 behind Cloudflare Tunnel - no public ingress"
  vpc_id      = var.vpc_id

  # Intentionally no ingress rules: cloudflared dials outbound to Cloudflare edge (7844/443).
  egress {
    description = "HTTPS egress for Cloudflare Tunnel, SSM, and security updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Cloudflare Tunnel (cloudflared QUIC/TCP 7844)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "udp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Cloudflare Tunnel TCP fallback (7844)"
    from_port   = 7844
    to_port     = 7844
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
