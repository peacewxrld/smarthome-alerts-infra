# SmartHome GitOps — infra repository

This public repository is the desired-state source of truth consumed by Argo CD. The `infra/` directory contains the Argo Rollout (stored in `deployment.yaml` to preserve the assignment's expected path), stable/canary Services, and the stable Ingress. The `policy/` directory contains Conftest/OPA rules run by the application repository's GitHub Actions workflow before it opens a pull request.

Do not put application source code or credentials in this repository. The namespace `gitops32` and ConfigMap `alerts-config` are managed by OpenTofu, so the Argo CD Application intentionally does not set `CreateNamespace=true`.
