import hmac
import json
import os
import platform
import re
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


TOKEN = os.environ["NODE_CONTROL_TOKEN"].encode()
NODE_NAME = os.environ.get("NODE_NAME", "s1")

VULNERABILITY_DIR = "/host/vulnerabilities"
ASLR_FILE = "/host/randomize_va_space"
CPUINFO_FILE = "/host/cpuinfo"

REQUIRED_MITIGATIONS = (
    "spectre_v1",
    "spectre_v2",
)


def read_text(path):
    with open(path, encoding="utf-8", errors="replace") as source:
        return source.read().strip()


def read_vulnerabilities():
    result = {}
    for name in sorted(os.listdir(VULNERABILITY_DIR)):
        path = os.path.join(VULNERABILITY_DIR, name)
        if os.path.isfile(path):
            result[name] = read_text(path)
    return result


def read_microcode():
    cpuinfo = read_text(CPUINFO_FILE)
    match = re.search(r"^microcode\s*:\s*(.+)$", cpuinfo, re.MULTILINE)
    return match.group(1).strip() if match else "unavailable"


def protected(value):
    normalized = value.strip().lower()
    return (
        normalized.startswith("mitigation:")
        or normalized.startswith("not affected")
        or "mitigation:" in normalized
    )


def evaluate():
    failures = []
    warnings = []

    try:
        aslr = int(read_text(ASLR_FILE))
    except (OSError, ValueError):
        aslr = None
        failures.append("aslr_state_unavailable")

    if aslr is not None and aslr != 2:
        failures.append("aslr_not_full")

    try:
        vulnerabilities = read_vulnerabilities()
    except OSError:
        vulnerabilities = {}
        failures.append("cpu_vulnerability_state_unavailable")

    for requirement in REQUIRED_MITIGATIONS:
        value = vulnerabilities.get(requirement)
        if value is None:
            failures.append(requirement + "_state_unavailable")
        elif not protected(value):
            failures.append(requirement + "_not_mitigated")

    for name, value in vulnerabilities.items():
        normalized = value.lower()
        if (
            normalized.startswith("vulnerable")
            or normalized.startswith("unknown")
            or "host state unknown" in normalized
        ):
            warnings.append({
                "control": name,
                "state": value,
            })

    permitted = not failures

    return {
        "policy_version": "ubi195-lab-v1",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "node": NODE_NAME,
        "kernel": platform.release(),
        "microcode": read_microcode(),
        "aslr": aslr,
        "required_mitigations": list(REQUIRED_MITIGATIONS),
        "vulnerabilities": vulnerabilities,
        "failures": failures,
        "warnings": warnings,
        "permitted": permitted,
        "decision": (
            "allowed_with_warnings"
            if permitted and warnings
            else "allowed"
            if permitted
            else "denied"
        ),
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_json(self, status, value):
        raw = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/healthz":
            self.send_json(200, {"status": "ok"})
            return

        if self.path != "/v1/status":
            self.send_json(404, {"error": "not_found"})
            return

        supplied = self.headers.get("Authorization", "").encode()
        if not hmac.compare_digest(supplied, b"Bearer " + TOKEN):
            self.send_json(401, {"error": "unauthorized"})
            return

        try:
            self.send_json(200, evaluate())
        except Exception:
            self.send_json(503, {"error": "node_state_unavailable"})


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()
