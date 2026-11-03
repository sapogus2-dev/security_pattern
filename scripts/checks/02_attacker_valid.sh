#!/usr/bin/env bash
set -u
set -o pipefail

URL="${GATEWAY_URL:-https://192.168.60.11:30080}"
CERT_DIR="${CERT_DIR:-$HOME/.security-pattern}"

for FILE in ca.crt valid-client.crt valid-client.key
do
  if [ ! -s "$CERT_DIR/$FILE" ]
  then
    echo "FAIL: отсутствует $CERT_DIR/$FILE"
    exit 1
  fi
done

RESPONSE=$(
  curl --fail-with-body --silent --show-error \
    --connect-timeout 5 --max-time 30 \
    --cacert "$CERT_DIR/ca.crt" \
    --cert "$CERT_DIR/valid-client.crt" \
    --key "$CERT_DIR/valid-client.key" \
    -X POST "$URL/jobs" \
    -H 'Content-Type: application/json' \
    --data '{
      "content_type":"text/plain",
      "content":"Valid request from attacker with trusted certificate."
    }' 2>&1
)
RESULT=$?

printf '%s\n' "$RESPONSE"

if [ "$RESULT" -eq 0 ] &&
   printf '%s' "$RESPONSE" |
   grep -q '"status":"accepted"'
then
  echo "PASS: запрос attacker с доверенным сертификатом принят"
  exit 0
fi

echo "FAIL: валидный запрос attacker отклонён"
exit 1
