import hashlib
import json
import os
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


NODE_CONTROL_URL = (
    "http://node-control.pattern-system.svc.cluster.local:"
    "8081/v1/status"
)
EXPECTED_NODE = "s1"
EXPECTED_POLICY = "ubi195-lab-v1"
MAX_STATE_AGE_SECONDS = 30


class NodeControlRejected(RuntimeError):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def parse_time(value):
    try:
        checked_at = datetime.fromisoformat(value)
    except (TypeError, ValueError) as error:
        raise NodeControlRejected(
            "invalid_node_check_time"
        ) from error

    if checked_at.tzinfo is None:
        raise NodeControlRejected("invalid_node_check_timezone")

    return checked_at.astimezone(timezone.utc)


def require_node_state():
    request = Request(
        NODE_CONTROL_URL,
        headers={
            "Authorization": (
                "Bearer " + os.environ["NODE_CONTROL_TOKEN"]
            ),
            "Accept": "application/json",
        },
    )

    try:
        with urlopen(request, timeout=5) as response:
            state = json.load(response)
    except HTTPError as error:
        raise NodeControlRejected(
            "node_control_rejected_request"
        ) from error
    except (URLError, TimeoutError, OSError, ValueError) as error:
        raise NodeControlRejected(
            "node_control_unavailable"
        ) from error

    if type(state) is not dict:
        raise NodeControlRejected("invalid_node_state")

    if state.get("node") != EXPECTED_NODE:
        raise NodeControlRejected("unexpected_execution_node")

    if state.get("policy_version") != EXPECTED_POLICY:
        raise NodeControlRejected("unexpected_policy_version")

    checked_at = parse_time(state.get("checked_at"))
    age = (datetime.now(timezone.utc) - checked_at).total_seconds()

    if age < -5 or age > MAX_STATE_AGE_SECONDS:
        raise NodeControlRejected("stale_node_state")

    if state.get("aslr") != 2:
        raise NodeControlRejected("aslr_not_full")

    if state.get("permitted") is not True:
        failures = state.get("failures") or []
        reason = failures[0] if failures else "node_not_permitted"
        raise NodeControlRejected(reason)

    if not isinstance(state.get("kernel"), str):
        raise NodeControlRejected("kernel_state_missing")

    if not isinstance(state.get("microcode"), str):
        raise NodeControlRejected("microcode_state_missing")

    return state


def bind_permit(state, admitted):
    permit = {
        "owner_id": admitted["owner_id"],
        "object_sha256": admitted["object_sha256"],
        "content_type": admitted["content_type"],
        "module_key_id": admitted["module_key_id"],
        "module_signature_verified": (
            admitted["module_signature_verified"]
        ),
        "node": state["node"],
        "policy_version": state["policy_version"],
        "kernel": state["kernel"],
        "microcode": state["microcode"],
        "checked_at": state["checked_at"],
        "decision": state["decision"],
    }

    canonical = json.dumps(
        permit,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    permit["digest"] = hashlib.sha256(canonical).hexdigest()
    return permit
