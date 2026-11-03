#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

apply_configmap() {
    namespace=$1
    name=$2
    shift 2

    sudo k3s kubectl -n "$namespace" \
        create configmap "$name" \
        "$@" \
        --dry-run=client -o yaml |
    sudo k3s kubectl apply -f -
}

apply_configmap pattern-app data-service-code \
    --from-file=main.py=services/data/main.py \
    --from-file=store.py=services/data/store.py \
    --from-file=outbox.py=services/data/outbox.py \
    --from-file=internal_api.py=services/data/internal_api.py \
    --from-file=audit_events.py=services/data/audit_events.py

apply_configmap pattern-app gateway-code \
    --from-file=main.py=services/gateway/main.py

apply_configmap pattern-app admission-code \
    --from-file=main.py=services/admission/main.py \
    --from-file=store.py=services/admission/store.py \
    --from-file=node_control.py=services/admission/node_control.py \
    --from-file=module_signing.py=services/admission/module_signing.py

apply_configmap pattern-app job-manager-code \
    --from-file=main.py=services/job_manager/main.py \
    --from-file=kube.py=services/job_manager/kube.py \
    --from-file=store.py=services/job_manager/store.py

apply_configmap pattern-exec executor-code \
    --from-file=main.py=services/executor/main.py

apply_configmap pattern-exec collector-code \
    --from-file=main.py=services/collector/main.py

apply_configmap pattern-observability job-monitor-code \
    --from-file=main.py=services/monitor/main.py

apply_configmap pattern-observability reaction-service-code \
    --from-file=main.py=services/reaction/main.py

sudo k3s kubectl -n pattern-app \
    create configmap module-signing-public \
    --from-file=course-module-signer-v1.pem=pki/module-signing/course-module-signer-v1.pub \
    --dry-run=client -o yaml |
sudo k3s kubectl apply -f -

echo "Core ConfigMaps synchronized"
