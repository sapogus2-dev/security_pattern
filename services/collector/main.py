import hashlib
import json
import os
import re
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import UUID


INPUT_FILE = "/input/object.txt"
RESULT_FILE = "/output/result.json"
MAX_RESULT_FILE = 65536
MAX_SUMMARY_SIZE = 32768


def load_result():
    size = os.path.getsize(RESULT_FILE)
    if not 0 < size <= MAX_RESULT_FILE:
        raise RuntimeError("invalid_result_file_size")

    with open(RESULT_FILE, "rb") as result_file:
        raw = result_file.read(MAX_RESULT_FILE + 1)

    result = json.loads(raw)

    expected = {
        "job_id",
        "owner_id",
        "object_sha256",
        "summary",
    }
    if type(result) is not dict or set(result) != expected:
        raise RuntimeError("invalid_result_fields")

    if any(type(result[key]) is not str for key in expected):
        raise RuntimeError("invalid_result_field_type")

    job_id = str(UUID(result["job_id"]))
    if job_id != os.environ["JOB_ID"]:
        raise RuntimeError("result_job_mismatch")

    if result["owner_id"] != os.environ["OWNER_ID"]:
        raise RuntimeError("result_owner_mismatch")

    object_hash = result["object_sha256"]
    if re.fullmatch(r"[0-9a-f]{64}", object_hash) is None:
        raise RuntimeError("invalid_result_hash")

    if object_hash != os.environ["OBJECT_SHA256"]:
        raise RuntimeError("result_hash_mismatch")

    if len(result["summary"].encode("utf-8")) > MAX_SUMMARY_SIZE:
        raise RuntimeError("result_summary_too_large")

    with open(INPUT_FILE, "rb") as input_file:
        actual_hash = hashlib.sha256(input_file.read()).hexdigest()

    if actual_hash != object_hash:
        raise RuntimeError("input_changed_after_execution")

    return result


def send_result(result):
    payload = json.dumps(
        result,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    request = Request(
        os.environ["JOB_MANAGER_URL"],
        data=payload,
        headers={
            "Authorization": "Bearer " + os.environ["JOB_MANAGER_TOKEN"],
            "Content-Type": "application/json",
        },
        method="POST",
    )

    try:
        with urlopen(request, timeout=20) as response:
            body = response.read().decode("utf-8")
            if response.status != 200:
                raise RuntimeError("unexpected_job_manager_status")
            print(body, flush=True)
    except HTTPError as error:
        details = error.read().decode("utf-8", errors="replace")
        raise RuntimeError(
            f"job_manager_rejected_result: {details[:300]}"
        ) from error
    except URLError as error:
        raise RuntimeError("job_manager_unavailable") from error


def main():
    result = load_result()
    send_result(result)
    print("collector_completed", flush=True)


if __name__ == "__main__":
    main()
