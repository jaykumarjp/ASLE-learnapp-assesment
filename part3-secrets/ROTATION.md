# Part 3, Task 4 — Zero-Downtime Rotation of the `orders-api` Database Password

## Why Single-User Rotation Causes an Outage Here
`orders-api` runs **3 replicas × 20 long-lived Postgres connections** and reads `DB_USER` / `DB_PASSWORD` **only once at pod start** (no dynamic reload, no retry after auth failure). If you rotate a single user's password in place, every new connection or pod restart fails immediately with `FATAL: password authentication failed` until all pods are restarted.

## Chosen Approach: Alternating-Users (Two-User) Rotation
Maintain two identical least-privilege Postgres roles (`orders_app_a` and `orders_app_b`) sharing the exact same schema grants via a group role (`orders_rw`). At any time, **both** users are valid during transition; Secrets Manager flips `AWSCURRENT` between them **only after** the new user is tested and **before** the previous user's password is changed on the next cycle.

- **Important:** `orders-api` must read **both** `DB_USER` and `DB_PASSWORD` from `orders-db` Secret (see `k8s/externalsecret.yaml` and `k8s/deployment.yaml`), not hardcode `orders_app`.
- **Connection-capacity check:** `maxSurge: 1` means up to **4 pods × 20 = 80 connections** briefly during rollout. Confirm RDS `max_connections` has headroom (≥100).

## Exact Order of Steps (Zero Downtime)
1. **Create group role & two app users (one-time bootstrap):**
   - `orders_rw` holds the app's exact `SELECT/INSERT/UPDATE/DELETE` grants (no DDL, no superuser).
   - Create `orders_app_a` and `orders_app_b` as members of `orders_rw`. Set `orders_app_a` as initial `AWSCURRENT` in `prod/orders-api/db`.
2. **Rotation Lambda runs (Sundays `03:00 UTC`, every 30 days):**
   - `createSecret`: generates new strong password for `orders_app_b` (inactive user) under `AWSPENDING`. **`orders_app_a` is untouched!**
   - `setSecret`: connects via RDS master secret and updates `orders_app_b`'s password in Postgres.
   - `testSecret`: opens a real connection as `orders_app_b` and runs `SELECT 1`.
   - `finishSecret`: moves `AWSCURRENT` stage to `orders_app_b` (previous `orders_app_a` stays valid as `AWSPREVIOUS`!).
3. **External Secrets syncs (`refreshInterval: 5m`):**
   - ESO updates Kubernetes Secret `orders-db` with `DB_USER=orders_app_b` and the new `DB_PASSWORD`.
4. **Stakater Reloader triggers graceful rolling restart:**
   - Deployment annotation `secret.reloader.stakater.com/reload: "orders-db"` (targeted — avoids unnecessary restarts from `reloader.stakater.com/auto: "true"`) updates pod template hash.
   - `maxSurge: 1`, `maxUnavailable: 0`, plus a **`PodDisruptionBudget` (`minAvailable: 2`)** brings up 1 new pod (using `orders_app_b`), waits for `/readyz` (real DB query!) to pass, drains old pod (`preStop: sleep 10`, `terminationGracePeriodSeconds: 60`), then repeats for replicas 2 and 3.
5. **Wait & verify before the old user (`orders_app_a`) is ever modified:**
   - Confirm **all 3 replicas** are running the new ReplicaSet revision with `DB_USER=orders_app_b`.
   - Query Postgres `pg_stat_activity` confirming **0 active sessions** remain for `orders_app_a`:
     ```sql
     SELECT usename, count(*) FROM pg_stat_activity GROUP BY usename;
     ```
   - Check application metrics (5xx rate, DB auth errors = `0`, connection pool saturation normal) for **24 hours**.
6. **Next cycle (30 days later):** `orders_app_a`'s password is replaced with a fresh random password while all live pods are already happily running on `orders_app_b`. **Old credentials never break live traffic.**

## Honest Rollback Procedure
- **During rolling restart:** If `/readyz` fails on the surge pod, Kubernetes **halts the rollout automatically** — all 3 old pods stay serving on `orders_app_a` (`AWSPREVIOUS`), which is still valid in Postgres!
- **After rollout:** Flipping `AWSCURRENT` back to `AWSPREVIOUS` works cleanly **only because** `orders_app_a`'s password was never overwritten yet (unlike single-user rotation, where restoring `AWSPREVIOUS` in Secrets Manager does **not** revert the password inside Postgres!).

## Note on Validation & Future Zero-Password Option
- **Staging validation first:** I have hands-on experience with AWS IAM roles and Secrets Manager, and recommend testing `aws secretsmanager rotate-secret` end-to-end in staging (confirming 0 auth errors, RDS `max_connections` headroom, and `/readyz` failure behavior) before enabling the prod schedule.
- **Long-term zero-password option (requires app change):** Once `orders-api` can refresh credentials on new connections instead of reading `DB_PASSWORD` once at startup, consider **RDS IAM Database Authentication** (15-minute short-lived tokens minted via the pod's IRSA role) to eliminate static DB passwords completely.
