# Add a New Secret in 3 Steps (No Ticket Required)

> **Goal:** Ship a new secret the **same day**, safely, with **zero production values** in Git or chat.

## Step 1 — Declare the Secret Shell in Terraform (PR)
Add your secret name to your service's Terraform file (`infra/secrets.tf`) using our shared module:

```hcl
module "my_secret" {
  source      = "./modules/service-secret"
  service     = "orders-api"
  secret_name = "prod/orders-api/stripe-webhook"
  env         = "prod"
}
```

Open a PR. Our CI validates it, checks least privilege, and auto-creates the **empty encrypted secret** plus exact IRSA permissions once merged (no value touches Git).

## Step 2 — Map It Into Your Kubernetes Service (PR)
Add the key to `k8s/externalsecret.yaml` (it points to your namespace's `SecretStore` — no cluster-admin needed):

```yaml
- secretKey: STRIPE_WEBHOOK_SECRET
  remoteRef:
    key: prod/orders-api/stripe-webhook
    property: value
```

Reference `STRIPE_WEBHOOK_SECRET` from the generated Kubernetes Secret in your `Deployment`. Stakater Reloader automatically rolls your pods whenever the value updates.

## Step 3 — Set the Value (No Chat, No Tickets)
- **Staging:** Set the value yourself in AWS Secrets Manager (console or CLI) using your staging SSO role.
- **Production:** For vendor/API keys you already have, paste directly into the AWS Secrets Manager secret created in Step 1 via your scoped write-only `SecretPut` role (you can **write/rotate**, not read back existing prod values!). For DB passwords, Secrets Manager generates and rotates them automatically — nobody ever sees them.

## Rules (30 Seconds to Remember)
- **Never** commit secrets to Git, `.env`, or `values.yaml`.
- **Never** paste secrets into Slack/Teams/email.
- **Need to rotate a vendor key?** Put the new value in Secrets Manager — External Secrets syncs within 5 minutes and Reloader restarts your pods gracefully.
- **Blocked or need help?** Ping `#platform-sec` with the secret **name** only (never the value).
