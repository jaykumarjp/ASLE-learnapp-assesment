# Hardened Cloudflare config for zone learnapp.example (fictional).
# Plan: Pro. Max 20 custom WAF rules (14 used, 6 free). Max 2 rate limiting rules (2 used, IP + cf.colo.id only).
# Provider pinned to ~> 4.52 per starter zone.tf.
#
# Rules REMOVED from original 18 (and why):
# - Old #2  ("Skip WAF for API"): Skipped Managed Ruleset on /api/*, letting 36 SQLi/traversal/Log4Shell probes through.
# - Old #10 ("Block old IOC list 2025-09"): Merged into active IOC rule #10 to reclaim Pro plan slots.
# - Old #11 ("Block old IOC list 2025-12"): Stale 2025 IOC list; replaced by active IOC rule #10.
# - Old #12 ("Block old IOC list 2026-03"): Stale IOC list; replaced by active IOC rule #10.
# - Old #17 ("Temp: block scraper 2026-04"): Disabled dead rule (AS64999) wasting a slot.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.52"
    }
  }
}

variable "zone_id" {
  type        = string
  description = "Cloudflare zone id of learnapp.example"
  default     = "0123456789abcdef0123456789abcdef"
}

resource "cloudflare_ruleset" "custom_waf" {
  zone_id     = var.zone_id
  name        = "learnapp custom WAF"
  description = "Custom firewall rules (14 of 20 Pro slots used)"
  kind        = "zone"
  phase       = "http_request_firewall_custom"

  # 1 — Emergency containment: block PHP execution in WordPress uploads (stops cache.php webshell)
  rules {
    description = "Block PHP execution in wp-content/uploads"
    expression  = "(http.host eq \"www.learnapp.example\" and starts_with(http.request.uri.path, \"/blog/wp-content/uploads/\") and lower(http.request.uri.path) contains \".php\")"
    action      = "block"
    enabled     = true
  }

  # 2 — Re-enabled (was disabled): blocks xmlrpc.php system.multicall amplification (150 requests / ~75k checks)
  rules {
    description = "Block xmlrpc"
    expression  = "(http.host eq \"www.learnapp.example\" and lower(http.request.uri.path) contains \"/xmlrpc.php\")"
    action      = "block"
    enabled     = true
  }

  # 3 — Fixed: challenge BOTH GET and POST to wp-login.php outside office (stops 260 POST brute-force attempts)
  rules {
    description = "Challenge wp-login outside office (GET and POST)"
    expression  = "(http.host eq \"www.learnapp.example\" and lower(http.request.uri.path) contains \"/wp-login.php\" and not ip.src in {192.0.2.0/28})"
    action      = "managed_challenge"
    enabled     = true
  }

  # 4 — Narrowed to www host & office range only; keeps current custom ruleset skip tight
  rules {
    description = "Allow office IPs to WordPress admin"
    expression  = "(http.host eq \"www.learnapp.example\" and starts_with(http.request.uri.path, \"/blog/wp-admin\") and ip.src in {192.0.2.0/28})"
    action      = "skip"
    action_parameters {
      ruleset = "current"
    }
    logging {
      enabled = true
    }
    enabled = true
  }

  # 5 — Fixed: do NOT block okhttp/4.x on /api/v1/media/download (restores Android background downloader until v6)
  rules {
    description = "Block scripted clients except Android media downloader"
    expression  = "(http.user_agent contains \"curl/\" or http.user_agent contains \"Go-http-client\" or http.user_agent contains \"zgrab\" or (starts_with(http.user_agent, \"okhttp/\") and not (http.host eq \"api.learnapp.example\" and http.request.uri.path eq \"/api/v1/media/download\")))"
    action      = "block"
    enabled     = true
  }

  # 6 — Defense-in-depth: block Log4Shell JNDI patterns in User-Agent or query string
  rules {
    description = "Block JNDI/Log4Shell probe patterns"
    expression  = "(lower(http.user_agent) contains \"jndi:\" or lower(http.request.uri.query) contains \"jndi:\")"
    action      = "block"
    enabled     = true
  }

  # 7 — Existing: block sanctioned countries
  rules {
    description = "Block sanctioned countries"
    expression  = "(ip.src.country in {\"KP\" \"IR\" \"SY\" \"CU\"})"
    action      = "block"
    enabled     = true
  }

  # 8 — Refined: exclude /api/ so mobile apps do not receive interactive JS/managed challenges on API requests
  rules {
    description = "Challenge high threat score on web/blog"
    expression  = "(cf.threat_score gt 30 and not starts_with(http.request.uri.path, \"/api/\"))"
    action      = "managed_challenge"
    enabled     = true
  }

  # 9 — Existing: block dotfiles & wp-config backups (merged old #7 and #8 to save a Pro slot)
  rules {
    description = "Block dotfiles and wp-config probes"
    expression  = "(lower(http.request.uri.path) contains \"/.env\" or lower(http.request.uri.path) contains \"/.git\" or lower(http.request.uri.path) contains \"wp-config\")"
    action      = "block"
    enabled     = true
  }

  # 10 — Merged active incident IOCs (2026-07 logs) replacing 3 stale IOC rules (#10/#11/#12)
  # Note: move longer-lived IOC sets to Cloudflare Account IP Lists during next refactor.
  rules {
    description = "Block active incident attacker IPs (2026-07)"
    expression  = "(ip.src in {198.51.100.210 198.51.100.211 203.0.113.200 198.51.100.77 203.0.113.45 203.0.113.46})"
    action      = "block"
    enabled     = true
  }

  # 11 — Narrowed: do not let verified bots skip WAF rules on /api/ or /blog/wp-admin
  rules {
    description = "Allow verified bots on public web/blog"
    expression  = "(cf.client.bot and http.host eq \"www.learnapp.example\" and not starts_with(http.request.uri.path, \"/blog/wp-admin\"))"
    action      = "skip"
    action_parameters {
      ruleset = "current"
    }
    enabled = true
  }

  # 12 — Existing: block WebDAV methods
  rules {
    description = "Block WebDAV methods"
    expression  = "(http.request.method in {\"PROPFIND\" \"MKCOL\" \"COPY\" \"MOVE\"})"
    action      = "block"
    enabled     = true
  }

  # 13 — Existing: block legacy API v0
  rules {
    description = "Block legacy API v0"
    expression  = "(starts_with(http.request.uri.path, \"/api/v0/\"))"
    action      = "block"
    enabled     = true
  }

  # 14 — Existing: block empty user agent and PHP outside WordPress (merged old #16 and #18)
  rules {
    description = "Block empty UA and PHP outside WordPress"
    expression  = "(http.user_agent eq \"\") or (lower(http.request.uri.path) contains \".php\" and not starts_with(http.request.uri.path, \"/blog/\"))"
    action      = "block"
    enabled     = true
  }
}

resource "cloudflare_ruleset" "rate_limit" {
  zone_id     = var.zone_id
  name        = "learnapp rate limits"
  description = "Rate limiting rules (2 of 2 Pro slots used; IP + cf.colo.id only)"
  kind        = "zone"
  phase       = "http_ratelimit"

  # 1 — Raised from 30 to 60/60s to stop blocking school NAT IPs (40+ students behind one IP, e.g. 203.0.113.150).
  # Note: distributed low-rate stuffing (AS64501, 4 req/min/IP) must be stopped in the app (per-account lockout + Turnstile + MFA).
  rules {
    description = "Login burst rate limit (school-NAT safe)"
    expression  = "(http.host eq \"api.learnapp.example\" and starts_with(http.request.uri.path, \"/api/v1/auth/\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 60
      mitigation_timeout  = 600
    }
    enabled = true
  }

  # 2 — New: cap fast burst voucher enumeration. Low-and-slow (3 req/min) still requires auth + high-entropy codes + app limits.
  rules {
    description = "Voucher check burst rate limit"
    expression  = "(http.host eq \"api.learnapp.example\" and starts_with(http.request.uri.path, \"/api/v2/vouchers/check\"))"
    action      = "block"
    ratelimit {
      characteristics     = ["ip.src", "cf.colo.id"]
      period              = 60
      requests_per_period = 10
      mitigation_timeout  = 600
    }
    enabled = true
  }
}
