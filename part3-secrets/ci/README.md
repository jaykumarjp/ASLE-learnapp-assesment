1. A developer opens a pull request; `security-checks` runs with zero AWS credentials and `contents: read`.
2. **Leaked secrets are stopped here** by `gitleaks` (full git history, `--exit-code=1`) plus GitHub push protection.
3. **Bad container images are stopped here** by `trivy image` failing on fixable `CRITICAL`/`HIGH` CVEs before anything is pushed.
4. Only after PR review and merge to `main` does `push-and-promote` run inside the protected `prod` Environment using short-lived OIDC (`gha-orders-api-deploy`, ECR push only) to push an immutable tag and update the GitOps repo.
5. Argo CD (`project: orders`, RBAC-restricted) syncs the overlay to staging automatically and to production with lead/on-call control (`prune: false`).
