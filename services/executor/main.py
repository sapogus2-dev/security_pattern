import hashlib
import json
import os
import subprocess
import sys


INPUT_FILE = "/input/object.txt"
OUTPUT_FILE = "/output/result.json"
TERMINATION_LOG = "/dev/termination-log"
MAX_RESULT_SIZE = 32768


def write_termination_reason(reason):
    with open(
        TERMINATION_LOG,
        "w",
        encoding="utf-8",
    ) as termination_log:
        termination_log.write(reason)
        termination_log.flush()
        os.fsync(termination_log.fileno())



def execute_signed_module(source):
    environment = {
        "HOME": "/tmp",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONHASHSEED": "0",
    }

    try:
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-c",
                source,
            ],
            cwd="/tmp",
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=8,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(
            "signed_module_timeout"
        ) from error

    stdout = result.stdout[:16384]
    stderr = result.stderr[:4096]

    if result.returncode != 0:
        message = stderr.decode(
            "utf-8",
            errors="replace",
        )
        raise RuntimeError(
            "signed_module_failed: "
            + message[:300]
        )

    return {
        "module_exit_code": result.returncode,
        "module_stdout": stdout.decode(
            "utf-8",
            errors="replace",
        ),
        "module_stdout_sha256": hashlib.sha256(
            stdout
        ).hexdigest(),
    }


def main():
    with open(INPUT_FILE, "rb") as source:
        raw = source.read()

    expected_hash = os.environ["OBJECT_SHA256"]
    actual_hash = hashlib.sha256(raw).hexdigest()
    if actual_hash != expected_hash:
        raise RuntimeError("input_hash_mismatch")

    text = raw.decode("utf-8")

    # Контролируемая попытка сетевого доступа из Executor.
    if text.strip() == "LAB_ATTACK_SOCKET":
        print(
            "simulated_database_connection_started",
            flush=True,
        )
        import socket

        try:
            connection = socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM,
            )
            connection.settimeout(3)
            connection.connect(
                ("192.168.50.12", 5432)
            )
        except PermissionError:
            write_termination_reason(
                "seccomp_socket_denied"
            )
            raise

        write_termination_reason(
            "unexpected_network_access"
        )
        raise RuntimeError(
            "unexpected_network_access"
        )

    # Контролируемая имитация исчерпания CPU.
    if text.strip() == "LAB_ATTACK_CPU_EXHAUSTION":
        print(
            "simulated_cpu_exhaustion_started",
            flush=True,
        )
        write_termination_reason(
            "cpu_exhaustion_detected"
        )
        while True:
            hashlib.sha256(raw).digest()

    content_type = os.environ.get(
        "CONTENT_TYPE",
        "text/plain",
    )

    if (
        content_type
        == "application/vnd.security-pattern.module+python"
    ):
        summary_value = {
            "kind": "signed_module",
            "sha256": actual_hash,
            **execute_signed_module(text),
        }
    elif content_type == "text/plain":
        summary_value = {
            "kind": "document",
            "characters": len(text),
            "lines": len(text.splitlines()),
            "words": len(text.split()),
            "sha256": actual_hash,
        }
    else:
        raise RuntimeError(
            "unsupported_executor_content_type"
        )

    summary = json.dumps(
        summary_value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )

    if len(summary.encode("utf-8")) > MAX_RESULT_SIZE:
        raise RuntimeError("result_too_large")

    result = {
        "job_id": os.environ["JOB_ID"],
        "owner_id": os.environ["OWNER_ID"],
        "object_sha256": actual_hash,
        "summary": summary,
    }

    encoded = json.dumps(
        result,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    descriptor = os.open(
        OUTPUT_FILE,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o600,
    )
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(encoded)
            output.flush()
            os.fsync(output.fileno())
    except Exception:
        try:
            os.unlink(OUTPUT_FILE)
        except FileNotFoundError:
            pass
        raise

    print("result_written_to_output_volume", flush=True)


if __name__ == "__main__":
    main()
