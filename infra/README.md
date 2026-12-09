# GitOps infra — variant 32

This tree is intentionally derived from the submitted Lab 6 Redis project. It migrates the stateful Redis database and backup path from namespace `state-230270-v32` to Terraform/OpenTofu-owned namespace `gitops32`, while adding the Lab 7 `alerts` HTTP API on port `8112`.

## Redis inherited from Lab 6

- StatefulSet `smartdom-redis`, Redis `7.4.2-alpine`, one replica, AOF enabled, 5Gi `data` PVC, StorageClass `default`.
- Headless Service `smartdom-redis-hl`; stable Pod DNS: `smartdom-redis-0.smartdom-redis-hl.gitops32.svc.cluster.local`.
- Separate 2Gi backup PVC and CronJob `smartdom-redis-backup` on the exact variant schedule `*/40 * * * *`.
- Redis credentials are not committed. Create `smartdom-redis-secret` before syncing the Application.
- `manual/redis-restore-job.yaml` is the Lab 6 restore Job adapted to `gitops32`. It is deliberately excluded from `kustomization.yaml` because restore must only be run manually after scaling Redis to zero.

## alerts application

The Rollout has two HTTP replicas and persists telemetry in the same Lab 6 key schema:

- `smartdom:device:<deviceId>` — hash with room/type/unit/last_value/updated_at;
- `smartdom:readings:<deviceId>` — bounded list of recent readings;
- `smartdom:config:alert_threshold_c` — threshold used by alerts (Redis value wins over ConfigMap fallback);
- `smartdom:alerts` — list of triggered temperature-alert events.

Kustomize lists only resources Argo CD should keep reconciled; it excludes Secret templates and one-off restore Job. Namespace and `alerts-config` are created by OpenTofu, not by Argo CD.
