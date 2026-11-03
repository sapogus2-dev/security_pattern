#!/usr/bin/env bash
set -u
set -o pipefail

URL="${GATEWAY_URL:-https://192.168.60.11:30080}"
CERT_DIR="${CERT_DIR:-$HOME/.security-pattern}"
MESSAGE="${MESSAGE:-Automatic valid job verification.}"

PAYLOAD=$(
  MESSAGE="$MESSAGE" python3 -c '
import json
import os
print(json.dumps({
    "content_type": "text/plain",
    "content": os.environ["MESSAGE"],
}, separators=(",", ":")))
'
)

RESPONSE=$(
  curl --fail-with-body --silent --show-error \
    --connect-timeout 5 --max-time 30 \
    --cacert "$CERT_DIR/ca.crt" \
    --cert "$CERT_DIR/valid-client.crt" \
    --key "$CERT_DIR/valid-client.key" \
    -X POST "$URL/jobs" \
    -H 'Content-Type: application/json' \
    --data "$PAYLOAD" 2>&1
)
RESULT=$?

printf '%s\n' "$RESPONSE"

if [ "$RESULT" -ne 0 ]
then
  echo "FAIL: валидное задание отклонено"
  exit 1
fi

JOB_ID=$(
  printf '%s' "$RESPONSE" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["job_id"])'
)

EXECUTOR=$(
  printf '%s' "$RESPONSE" |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["executor"])'
)

echo "PASS: валидное задание принято"
echo "JOB_ID=$JOB_ID"
echo "EXECUTOR=$EXECUTOR"
