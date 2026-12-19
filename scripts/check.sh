#!/usr/bin/env bash
# Runs the exact same validation & secret-scanning checks locally as .github/workflows/checks.yml.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "=== 1. Terraform formatting check ==="
terraform fmt -check -recursive part1-cloudflare part3-secrets/terraform

echo "=== 2. Terraform validate (all modules, -backend=false) ==="
for dir in "part1-cloudflare" "part1-cloudflare/network" "part3-secrets/terraform"; do
  echo "--- Validating $dir ---"
  terraform -chdir="$dir" init -backend=false -input=false -no-color >/dev/null
  terraform -chdir="$dir" validate -no-color
done

echo "=== 3. YAML syntax check (k8s, argocd, ci, .github/workflows) ==="
python3 - <<'PY'
import glob, sys, yaml
files = (
    glob.glob("part3-secrets/k8s/*.yaml")
    + glob.glob("part3-secrets/argocd/*.yaml")
    + glob.glob("part3-secrets/ci/*.yml")
    + glob.glob(".github/workflows/*.yml")
)
for f in sorted(files):
    with open(f, encoding="utf-8") as fh:
        list(yaml.safe_load_all(fh))
    print(f"OK: {f}")
if not files:
    sys.exit("No YAML files found!")
PY

echo "=== 4. Secret scan (gitleaks if available, else python check) ==="
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source=. --redact --no-banner --exit-code=1
else
  echo "INFO: gitleaks not found locally; running regex fallback (CI runs gitleaks)."
  python3 - <<'PY'
import pathlib, re, sys
pat = re.compile(r'(AKIA[0-9A-Z]{16}|psp_live_[A-Za-z0-9]{16,}|BEGIN (RSA|OPENSSH|PRIVATE) KEY)')
hits = []
allow = {"AKIAIOSFODNN7EXAMPLE", "AKIAI44QH8DHBEXAMPLE", "AKIAQ4QUOTESVC7XJK3M", "AKIAZ7FIXTURE5TESTX2"}
for p in pathlib.Path(".").rglob("*"):
    if p.is_file() and ".git" not in p.parts and ".terraform" not in p.parts:
        try:
            txt = p.read_text(encoding="utf-8")
        except Exception:
            continue
        for i, line in enumerate(txt.splitlines(), 1):
            for m in pat.finditer(line):
                val = m.group(0)
                if val in allow:
                    continue
                hits.append(f"{p}:{i}: {val[:10]}...")
if hits:
    print("SECRET HITS:")
    for h in hits:
        print(" ", h)
    sys.exit(1)
print("OK: zero unexpected secret patterns found.")
PY
fi

echo ""
echo "=== ALL CHECKS PASSED ==="
