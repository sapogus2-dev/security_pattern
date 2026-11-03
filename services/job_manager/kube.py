import json
import ssl
from urllib.error import HTTPError
from urllib.request import Request, urlopen


API = "https://kubernetes.default.svc"
NAMESPACE = "pattern-exec"
TOKEN_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/token"
CA_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"


class KubernetesError(RuntimeError):
    pass


def api_request(path, method="GET", value=None,
                content_type="application/json"):
    with open(TOKEN_FILE, encoding="utf-8") as token_file:
        token = token_file.read().strip()

    body = None
    if value is not None:
        body = json.dumps(value, ensure_ascii=False).encode("utf-8")

    request = Request(
        API + path,
        data=body,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": content_type,
            "Accept": "application/json",
        },
    )

    context = ssl.create_default_context(cafile=CA_FILE)

    try:
        with urlopen(request, context=context, timeout=15) as response:
            raw = response.read()
            return json.loads(raw) if raw else {}
    except HTTPError as error:
        details = error.read().decode("utf-8", errors="replace")
        raise KubernetesError(
            f"kubernetes_api_{error.code}: {details[:500]}"
        ) from error


def delete_configmap(name):
    try:
        api_request(
            f"/api/v1/namespaces/{NAMESPACE}/configmaps/{name}",
            method="DELETE",
            value={},
        )
    except KubernetesError:
        pass


def stop_executor(job_id):
    job_name = "exec-" + job_id.lower()
    config_name = "job-input-" + job_id.lower()

    delete_options = {
        "apiVersion": "v1",
        "kind": "DeleteOptions",
        "gracePeriodSeconds": 0,
        "propagationPolicy": "Foreground",
    }

    deleted = True

    try:
        api_request(
            f"/apis/batch/v1/namespaces/"
            f"{NAMESPACE}/jobs/{job_name}",
            method="DELETE",
            value=delete_options,
        )
    except KubernetesError as error:
        if "kubernetes_api_404:" in str(error):
            deleted = False
        else:
            raise

    delete_configmap(config_name)
    return deleted


def launch_executor(admitted):
    job_id = admitted["job_id"]
    suffix = job_id.lower()
    config_name = "job-input-" + suffix
    job_name = "exec-" + suffix

    configmap = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": config_name,
            "namespace": NAMESPACE,
            "labels": {
                "app": "isolated-executor",
                "security-pattern/job-id": job_id,
            },
        },
        "data": {
            "object.txt": admitted["content"],
        },
    }

    api_request(
        f"/api/v1/namespaces/{NAMESPACE}/configmaps",
        method="POST",
        value=configmap,
    )

    job = {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": job_name,
            "namespace": NAMESPACE,
            "labels": {
                "app": "isolated-executor",
                "security-pattern/job-id": job_id,
            },
            "annotations": {
                "security-pattern/content-type": (
                    admitted["content_type"]
                ),
                "security-pattern/policy-version": (
                    admitted["permit"]["policy_version"]
                ),
                "security-pattern/execution-node": (
                    admitted["permit"]["node"]
                ),
                "security-pattern/object-sha256": (
                    admitted["object_sha256"]
                ),
                "security-pattern/permit-digest": (
                    admitted["permit"]["digest"]
                ),
            },
        },
        "spec": {
            "backoffLimit": 0,
            "activeDeadlineSeconds": 30,
            "ttlSecondsAfterFinished": 600,
            "template": {
                "metadata": {
                    "labels": {
                        "app": "isolated-executor",
                        "security-pattern/job-id": job_id,
                    },
                    "annotations": {
                "security-pattern/content-type": (
                    admitted["content_type"]
                ),
                        "security-pattern/policy-version": (
                            admitted["permit"]["policy_version"]
                        ),
                        "security-pattern/execution-node": (
                            admitted["permit"]["node"]
                        ),
                        "security-pattern/permit-digest": (
                            admitted["permit"]["digest"]
                        ),
                    },
                },
                "spec": {
                    "restartPolicy": "Never",
                    "automountServiceAccountToken": False,
                    "nodeSelector": {
                        "kubernetes.io/hostname": "s1",
                    },
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 1000,
                        "runAsGroup": 1000,
                        "fsGroup": 1000,
                        "seccompProfile": {
                            "type": "RuntimeDefault",
                        },
                    },
                    "initContainers": [
                        {
                            "name": "executor",
                            "image": "python:3.12-slim-bookworm",
                            "command": [
                                "python", "-u", "/executor/main.py",
                            ],
                            "env": [
                                {
                                    "name": "PYTHONDONTWRITEBYTECODE",
                                    "value": "1",
                                },
                                {
                                    "name": "HOME",
                                    "value": "/tmp",
                                },
                                {
                                    "name": "JOB_ID",
                                    "value": job_id,
                                },
                                {
                                    "name": "OWNER_ID",
                                    "value": admitted["owner_id"],
                                },
                                {
                                    "name": "OBJECT_SHA256",
                                    "value": admitted["object_sha256"],
                                },
                                {
                                    "name": "CONTENT_TYPE",
                                    "value": admitted["content_type"],
                                },
                            ],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {
                                    "drop": ["ALL"],
                                },
                                "seccompProfile": {
                                    "type": "Localhost",
                                    "localhostProfile": (
                                        "profiles/"
                                        "executor-no-network.json"
                                    ),
                                },
                            },
                            "resources": {
                                "requests": {
                                    "cpu": "25m",
                                    "memory": "32Mi",
                                },
                                "limits": {
                                    "cpu": "250m",
                                    "memory": "128Mi",
                                },
                            },
                            "volumeMounts": [
                                {
                                    "name": "executor-code",
                                    "mountPath": "/executor",
                                    "readOnly": True,
                                },
                                {
                                    "name": "input",
                                    "mountPath": "/input",
                                    "readOnly": True,
                                },
                                {
                                    "name": "output",
                                    "mountPath": "/output",
                                },
                                {
                                    "name": "temporary",
                                    "mountPath": "/tmp",
                                },
                            ],
                        },
                    ],
                    "containers": [
                        {
                            "name": "collector",
                            "image": "python:3.12-slim-bookworm",
                            "command": [
                                "python", "-u", "/collector/main.py",
                            ],
                            "env": [
                                {
                                    "name": "PYTHONDONTWRITEBYTECODE",
                                    "value": "1",
                                },
                                {
                                    "name": "HOME",
                                    "value": "/tmp",
                                },
                                {
                                    "name": "JOB_ID",
                                    "value": job_id,
                                },
                                {
                                    "name": "OWNER_ID",
                                    "value": admitted["owner_id"],
                                },
                                {
                                    "name": "OBJECT_SHA256",
                                    "value": admitted["object_sha256"],
                                },
                                {
                                    "name": "JOB_MANAGER_URL",
                                    "value": (
                                        "http://job-manager."
                                        "pattern-app.svc.cluster.local:"
                                        "8080/v1/results"
                                    ),
                                },
                                {
                                    "name": "JOB_MANAGER_TOKEN",
                                    "valueFrom": {
                                        "secretKeyRef": {
                                            "name": "collector-job-manager-auth",
                                            "key": "COLLECTOR_JOB_MANAGER_TOKEN",
                                        },
                                    },
                                },
                            ],
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {
                                    "drop": ["ALL"],
                                },
                            },
                            "resources": {
                                "requests": {
                                    "cpu": "25m",
                                    "memory": "32Mi",
                                },
                                "limits": {
                                    "cpu": "200m",
                                    "memory": "128Mi",
                                },
                            },
                            "volumeMounts": [
                                {
                                    "name": "collector-code",
                                    "mountPath": "/collector",
                                    "readOnly": True,
                                },
                                {
                                    "name": "input",
                                    "mountPath": "/input",
                                    "readOnly": True,
                                },
                                {
                                    "name": "output",
                                    "mountPath": "/output",
                                    "readOnly": True,
                                },
                                {
                                    "name": "temporary",
                                    "mountPath": "/tmp",
                                },
                            ],
                        },
                    ],
                    "volumes": [
                        {
                            "name": "executor-code",
                            "configMap": {
                                "name": "executor-code",
                            },
                        },
                        {
                            "name": "collector-code",
                            "configMap": {
                                "name": "collector-code",
                            },
                        },
                        {
                            "name": "input",
                            "configMap": {
                                "name": config_name,
                            },
                        },
                        {
                            "name": "output",
                            "emptyDir": {
                                "sizeLimit": "1Mi",
                            },
                        },
                        {
                            "name": "temporary",
                            "emptyDir": {
                                "sizeLimit": "16Mi",
                            },
                        },
                    ],
                },
            },
        },
    }

    try:
        created_job = api_request(
            f"/apis/batch/v1/namespaces/{NAMESPACE}/jobs",
            method="POST",
            value=job,
        )
    except Exception:
        delete_configmap(config_name)
        raise

    owner_reference = {
        "metadata": {
            "ownerReferences": [
                {
                    "apiVersion": "batch/v1",
                    "kind": "Job",
                    "name": job_name,
                    "uid": created_job["metadata"]["uid"],
                    "controller": True,
                    "blockOwnerDeletion": True,
                },
            ],
        },
    }

    try:
        api_request(
            f"/api/v1/namespaces/{NAMESPACE}/"
            f"configmaps/{config_name}",
            method="PATCH",
            value=owner_reference,
            content_type="application/merge-patch+json",
        )
    except KubernetesError:
        # На выполнение задания это не влияет; ConfigMap можно удалить позже.
        pass

    return job_name
