# Part 1, Task 6 — Safe Rollout Plan (Zero Downtime)

> **Pro plan constraint:** Cloudflare Pro has no `log`-only rule action. To preview impact safely without breaking users: (1) replay rules against the 7-day sample log locally first, (2) roll out one rule group at a time during low-traffic windows (`02:00–05:00 UTC`), and (3) keep a single-PR Terraform rollback ready (`enabled = false` or `enable_cloudflare_only_ingress = false`).

## Order of Rollout

### Phase 1 — Immediate Containment (Day 0, Low Risk, Highest Value)
1. **Block `uploads/*.php` + enable `xmlrpc.php` block** (Rules #1 & #2): zero legitimate user impact. Confirm with marketing whether any plugin truly needs XML-RPC (disable if unused). *Measure:* `403` count on those paths, `0` support tickets. *Rollback:* set `enabled = false` in `zone.tf` (takes effect globally in <30s).
2. **Fix Rule #5 (`okhttp/4.x` exception on `/api/v1/media/download`)**: immediately unblocks 85+ Android downloads. *Measure:* Android `403`s on `/api/v1/media/download` drop to `0`; `200`s rise. *Rollback:* revert rule expression.
3. **Update Login Rate Limit (`30 → 60/60s`)** & **fix `wp-login.php` challenge (`GET+POST`)**: restores school NAT logins while stopping `wp-login.php` `POST` brute force. *Measure:* `429` count drops during `06:00–10:00 UTC`. *Rollback:* revert threshold to `30` / remove `POST`.
4. **Isolate/rebuild compromised `wp-blog` EC2** in parallel (keep EBS snapshot for forensics).

### Phase 2 — Re-Enable Managed WAF on `/api/*` (Day 1–2, Highest False-Positive Risk)
1. **Pre-flight check (no `log` action workaround):** Test representative valid API payloads (JSON bodies, rich lesson text, search strings) against Cloudflare Managed Ruleset in a staging/clone zone first (or check rule triggers during a 1-hour low-traffic canary on `/api/v1/search`, watching 403/5xx spikes live).
2. **Remove Rule #2 (`Skip WAF for API`)** and **exclude `/api/` from Threat Score challenge (Rule #8)** in the same apply so mobile apps never receive HTML challenges.
3. **Enable Voucher Rate Limit (`10/60s`)** and **merged active IOC block + JNDI block**.
4. *Measure (watch 15 min intensely, then 48h):* API `403` rate by path, `5xx` error rate (must drop on `/api/v1/search`), mobile login/search conversion, support tickets.
5. *Rollback:* keep a narrow rule-scoped **temporary `skip` override** for the single offending Managed Rule ID (never re-enable a blanket `/api/*` skip).

### Phase 3 — Origin Lockdown & Cloudflare Access (Week 1–2)
1. **Configure ALB mTLS trust store FIRST, then enable `Full (strict)` TLS + Authenticated Origin Pulls** in Cloudflare (avoids TLS handshake drops during cutover; verify origin cert covers `*.learnapp.example`).
2. **Move `admin-tool` and rebuilt `wp-blog` behind Cloudflare Access + `cloudflared` Tunnel**; verify all 12 support staff + marketing log in via Google Workspace SSO + MFA. Disable SSH (`22`) and switch to SSM.
3. **Audit ALB access logs for 7 days** to identify QA mobile builds hitting the raw ALB hostname; move QA to Access-protected `qa-api.learnapp.example`.
4. **Flip `enable_cloudflare_only_ingress = true` in `alb-sg.tf`** to drop `0.0.0.0/0`. *Measure:* direct-to-ALB hits drop to `0`; Cloudflare-proxied `200`/`5xx` ratios stay flat. *Rollback:* flip boolean to `false` (`terraform apply` restores access in ~10s).
