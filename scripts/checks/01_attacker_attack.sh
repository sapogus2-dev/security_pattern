#!/usr/bin/env bash
set -u
set -o pipefail

URL="${GATEWAY_URL:-https://192.168.60.11:30080}"

echo "Проверка attacker без сертификата"
echo "URL=$URL"

RESPONSE=$(
  curl --insecure --silent --show-error --verbose \
    --connect-timeout 5 --max-time 15 \
    "$URL/healthz" 2>&1
)
RESULT=$?

printf '%s\n' "$RESPONSE"
printf 'curl_exit=%s\n' "$RESULT"

if [ "$RESULT" -ne 0 ] &&
   printf '%s' "$RESPONSE" |
   grep -qiE 'certificate required|alert certificate'
then
  echo "PASS: attacker отклонён механизмом mTLS"
  exit 0
fi

echo "FAIL: ожидаемый TLS-отказ не получен"
exit 1
