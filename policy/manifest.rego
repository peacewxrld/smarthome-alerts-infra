package main

import rego.v1

# Policy as code, variant 32 (alerts + Redis carried forward from Lab 6).
#
# Every check is written as `not <field> == <expected>` on purpose: in Rego a
# comparison such as `field != expected` is *undefined* (the rule silently does not
# fire) when the field is missing, so a manifest could skip a requirement by simply
# omitting it. The `not ... ==` form fails the check for a missing field as well.

app_image_pattern := `^ghcr\.io/peacewxrld/alerts:(bootstrap|[a-f0-9]{40})$`

alerts_services := {"alerts-stable", "alerts-canary"}

required_labels := {
	"org.bstu.course": "RSIOT",
	"org.bstu.variant": "32",
	"org.bstu.slug": "230270-v32",
}

# ---- student metadata on every object that identifies the stand ---------------

deny contains msg if {
	input.kind in {"Rollout", "Service", "Ingress", "StatefulSet", "CronJob", "PersistentVolumeClaim", "StorageClass"}
	some label, expected in required_labels
	not input.metadata.labels[label] == expected
	msg := sprintf("%s/%s must carry label %s=%s", [input.kind, input.metadata.name, label, expected])
}

# ---- alerts Rollout -----------------------------------------------------------

deny contains msg if {
	input.kind == "Rollout"
	not input.metadata.namespace == "gitops32"
	msg := "alerts Rollout must be deployed to namespace gitops32"
}

deny contains msg if {
	input.kind == "Rollout"
	not input.spec.replicas == 2
	msg := "alerts Rollout must declare exactly two replicas"
}

deny contains msg if {
	input.kind == "Rollout"
	not input.spec.template.spec.securityContext.runAsNonRoot == true
	msg := "alerts pods must run as non-root"
}

deny contains msg if {
	input.kind == "Rollout"
	not input.spec.template.spec.securityContext.runAsUser == 65532
	msg := "alerts pods must use UID 65532"
}

deny contains msg if {
	input.kind == "Rollout"
	some container in input.spec.template.spec.containers
	not regex.match(app_image_pattern, container.image)
	msg := sprintf("image %q must be ghcr.io/peacewxrld/alerts:bootstrap or :<40-character commit SHA>", [container.image])
}

deny contains msg if {
	input.kind == "Rollout"
	some container in input.spec.template.spec.containers
	not exposes_port(container, 8112)
	msg := "alerts container must expose containerPort 8112"
}

deny contains msg if {
	input.kind == "Rollout"
	some container in input.spec.template.spec.containers
	not container.readinessProbe.httpGet.path == "/health/ready"
	msg := "readiness probe must use /health/ready (checks Redis connectivity)"
}

deny contains msg if {
	input.kind == "Rollout"
	some container in input.spec.template.spec.containers
	not container.livenessProbe.httpGet.path == "/health/live"
	msg := "liveness probe must use /health/live (process only, no Redis)"
}

deny contains msg if {
	input.kind == "Rollout"
	some container in input.spec.template.spec.containers
	not container.securityContext.allowPrivilegeEscalation == false
	msg := "alerts container must set allowPrivilegeEscalation: false"
}

deny contains msg if {
	input.kind == "Rollout"
	some container in input.spec.template.spec.containers
	not container.securityContext.readOnlyRootFilesystem == true
	msg := "alerts container must use a read-only root filesystem"
}

deny contains msg if {
	input.kind == "Rollout"
	some container in input.spec.template.spec.containers
	not container.resources.limits.memory
	msg := "alerts container must declare a memory limit"
}

# canary: exactly 10 percent -> pause 30s -> 100 percent
deny contains msg if {
	input.kind == "Rollout"
	not count(input.spec.strategy.canary.steps) == 3
	msg := "canary must declare exactly three steps: 10 percent, pause, 100 percent"
}

deny contains msg if {
	input.kind == "Rollout"
	not input.spec.strategy.canary.steps[0].setWeight == 10
	msg := "canary must start at 10 percent"
}

deny contains msg if {
	input.kind == "Rollout"
	not input.spec.strategy.canary.steps[1].pause.duration == "30s"
	msg := "canary must pause for 30 seconds"
}

deny contains msg if {
	input.kind == "Rollout"
	not input.spec.strategy.canary.steps[2].setWeight == 100
	msg := "canary must finish at 100 percent"
}

# ---- alerts Services / Ingress (not Redis' headless Service) -------------------

deny contains msg if {
	input.kind == "Service"
	input.metadata.name in alerts_services
	not input.metadata.namespace == "gitops32"
	msg := sprintf("Service %s must be deployed to namespace gitops32", [input.metadata.name])
}

deny contains msg if {
	input.kind == "Service"
	input.metadata.name in alerts_services
	some port in input.spec.ports
	not port.targetPort == 8112
	msg := sprintf("Service %s targetPort must be 8112", [input.metadata.name])
}

deny contains msg if {
	input.kind == "Ingress"
	not input.metadata.namespace == "gitops32"
	msg := "alerts Ingress must be deployed to namespace gitops32"
}

# ---- Redis carried forward from Lab 6 -----------------------------------------

deny contains msg if {
	input.kind == "Service"
	input.metadata.name == "smartdom-redis-hl"
	not input.spec.clusterIP == "None"
	msg := "Redis Service must remain Headless (clusterIP: None)"
}

deny contains msg if {
	input.kind == "StatefulSet"
	input.metadata.name == "smartdom-redis"
	not input.metadata.namespace == "gitops32"
	msg := "Redis StatefulSet must live in namespace gitops32"
}

deny contains msg if {
	input.kind == "StatefulSet"
	input.metadata.name == "smartdom-redis"
	not input.spec.replicas == 1
	msg := "Redis remains a single stateful primary (replicas: 1)"
}

deny contains msg if {
	input.kind == "StatefulSet"
	input.metadata.name == "smartdom-redis"
	not input.spec.volumeClaimTemplates[0].spec.resources.requests.storage == "5Gi"
	msg := "Redis data PVC must be 5Gi"
}

deny contains msg if {
	input.kind == "StatefulSet"
	input.metadata.name == "smartdom-redis"
	not input.spec.volumeClaimTemplates[0].spec.storageClassName == "default"
	msg := "Redis data PVC must use StorageClass default"
}

deny contains msg if {
	input.kind == "StatefulSet"
	input.metadata.name == "smartdom-redis"
	not input.spec.persistentVolumeClaimRetentionPolicy.whenDeleted == "Retain"
	msg := "Redis PVCs must be retained when the StatefulSet is deleted"
}

deny contains msg if {
	input.kind == "StatefulSet"
	input.metadata.name == "smartdom-redis"
	not contains(input.spec.template.spec.containers[0].args[0], "appendonly yes")
	msg := "Redis must keep AOF enabled"
}

deny contains msg if {
	input.kind == "CronJob"
	input.metadata.name == "smartdom-redis-backup"
	not input.spec.schedule == "*/40 * * * *"
	msg := "Redis backup CronJob schedule must remain */40 * * * *"
}

deny contains msg if {
	input.kind == "PersistentVolumeClaim"
	input.metadata.name == "smartdom-redis-backup"
	not input.spec.resources.requests.storage == "2Gi"
	msg := "Redis backup PVC must remain separate and sized 2Gi"
}

deny contains msg if {
	input.kind == "StorageClass"
	input.metadata.name == "default"
	not input.provisioner == "rancher.io/local-path"
	msg := "StorageClass default must use rancher.io/local-path"
}

deny contains msg if {
	input.kind == "StorageClass"
	input.metadata.name == "default"
	not input.volumeBindingMode == "WaitForFirstConsumer"
	msg := "StorageClass default must use WaitForFirstConsumer"
}

# ---- helpers ---------------------------------------------------------------------

exposes_port(container, port) if {
	some declared in container.ports
	declared.containerPort == port
}
