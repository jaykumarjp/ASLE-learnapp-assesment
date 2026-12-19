# Part 1, Task 5 — Origin Bypass Risks & Target Network Design

## Ways Traffic Can Bypass Cloudflare Today (and Other Unacceptable Design Flaws)

1. **Direct hit to AWS ALB hostname (`k8s-public-ingress`):** `alb-public` allows `443` from `0.0.0.0/0`. Anyone can skip Cloudflare WAF and rate limits completely.
2. **Direct hit to WordPress EC2 (`198.51.100.40`):** `wp-blog` allows `80` and `443` from `0.0.0.0/0` on a public IP.
3. **Plain HTTP (`80`) on WordPress:** Unencrypted traffic and direct credential exposure.
4. **SSH (`22`) open to `0.0.0.0/0`:** Agency SSH exposed to the entire internet for brute force and RCE risk.
5. **Origin discovery via TLS cert (`*.learnapp.example`):** The ALB serves the wildcard ACM certificate to any scanner, linking the AWS IP directly to `learnapp.example` (Censys/Shodan).
6. **Cloudflare SSL mode = `Full` (not `Full (strict)`):** Cloudflare does not validate the origin's certificate — allows MITM between edge and origin.
7. **`admin.learnapp.example` shares the public ALB with no MFA/SSO:** Relies only on local accounts and password login from home IPs.
8. **QA mobile builds hitting ALB hostname directly:** Normalizes WAF bypass and creates a blocker when locking down the origin SG.
9. **Compromised WordPress host sharing an exposure model with core ops:** No isolation, outdated PHP 8.1, unpatched plugins.

---

## Target Architecture (Public, Staff/Admin, and Blog Paths)

```mermaid
flowchart LR
  subgraph Public["Public Users (Mobile & Web)"]
    U["App / Web Users"]
  end

  subgraph Staff["Staff & Agency"]
    S["~12 Support Staff (Google Workspace)"]
    M["Marketing / Agency"]
  end

  subgraph CF["Cloudflare (Pro + Free Zero Trust)"]
    WAF["Proxied Edge + WAF + Rate Limit<br/>Full (strict) + mTLS Origin Pulls"]
    ACCESS["Cloudflare Access<br/>(Google Workspace SSO + MFA)"]
  end

  subgraph AWS["AWS VPC (eu-west-1)"]
    ALB["Public ALB (SG: CF IPs only + mTLS)<br/>api.learnapp.example"]
    EKS["EKS ingress-nginx -> api pods"]
    ADMIN["Internal ALB / Tunnel<br/>admin-tool (no public route)"]
    WP["Rebuilt EC2 wp-blog (private subnet)<br/>SG: zero ingress, cloudflared + SSM"]
  end

  U --> WAF --> ALB --> EKS
  S --> ACCESS --> ADMIN
  M --> ACCESS --> WP
  WAF -->|"Cloudflare Tunnel (outbound only)"| WP
```

- **Public path (`api`, `app`):** Cloudflare Pro (WAF + rate limits + `Full (strict)` + **Authenticated Origin Pulls mTLS**) → ALB (`alb-public` SG allows **Cloudflare IPv4/IPv6 ranges only**, plus ALB mTLS verifying the Cloudflare CA certificate).
- **Staff & admin path (`admin.learnapp.example`):** Remove `admin-tool` from the public ALB ingress; publish via **Cloudflare Access (Zero Trust free tier, up to 50 users — covers 12 staff easily!)** backed by **Google Workspace SSO + phishing-resistant MFA**, reaching `admin-tool` over a private `cloudflared` tunnel. Disable local password login as primary auth.
- **Blog path (`www.learnapp.example/blog/*`):** Rebuild compromised `wp-blog` EC2 in a **private subnet (no public IP, zero inbound SG rules)** running `cloudflared` (Cloudflare Tunnel) for outbound-only delivery; protect `/blog/wp-admin` and `/blog/wp-login.php` with **Cloudflare Access**. Replace port `22` SSH completely with **AWS SSM Session Manager** (IAM-gated, audited).
- **Internal QA builds:** Point QA at a dedicated Access-protected hostname (`qa-api.learnapp.example`) or VPN instead of the raw ALB DNS name.

---

## Origin-Lock Choice & Trade-Off vs Rejected Alternative

| Option | Decision | Why / Trade-Off |
|---|---|---|
| **Cloudflare IP Allowlist + Authenticated Origin Pulls (mTLS) + `Full (strict)`** *(for `api` ALB)* | **Chosen for EKS ALB** | Zero extra tunnel hops or bandwidth bottleneck for mobile API traffic; blocks both direct IP hits (SG) and spoofing from another customer's Cloudflare zone (mTLS). Trade-off: Cloudflare IP ranges can change (solved via Terraform `data.cloudflare_ip_ranges` sync job) and ALB still has a public endpoint/TLS listener. |
| **Cloudflare Tunnel (`cloudflared`)** *(for `wp-blog` & `admin-tool`)* | **Chosen for Blog & Admin** | Eliminates public IPs, port 22/80/443 ingress, and cert-scanning discovery completely on low-traffic apps. |
| **Rejected alternative: Secret custom HTTP header (`X-Origin-Verify`) only** | **Rejected** | Easy to deploy, but weaker than mTLS: if leaked in logs/errors/config, any attacker can bypass Cloudflare directly while SG stays `0.0.0.0/0`; requires ongoing manual secret rotation without stopping port-scan/DDoS hits against the ALB. |
| **Rejected alternative: Cloudflare Tunnel for the main high-traffic API** | **Rejected (for now)** | Adds extra HA/scaling operational burden for a 3-person platform team managing EKS ingress, compared to native ALB + SG + mTLS. |
