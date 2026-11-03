#!/usr/bin/env bash
set -u
set -o pipefail

URL="${GATEWAY_URL:-https://192.168.60.11:30080}"
REQUESTS="${REQUESTS:-100}"
CONCURRENCY="${CONCURRENCY:-5}"
DURATION="${DURATION:-20}"
OUTPUT="${OUTPUT:-/tmp/security-pattern-load-$(date +%Y%m%d-%H%M%S).txt}"

case "$URL" in
  https://192.168.60.11:30080|https://192.168.50.11:30080)
    ;;
  *)
    echo "FAIL: разрешён только лабораторный Gateway"
    exit 1
    ;;
esac

if [ "$REQUESTS" -gt 500 ] ||
   [ "$CONCURRENCY" -gt 10 ] ||
   [ "$DURATION" -gt 30 ]
then
  echo "FAIL: превышены безопасные ограничения"
  echo "Максимум: REQUESTS=500 CONCURRENCY=10 DURATION=30"
  exit 1
fi

export URL

echo "Ограниченная нагрузочная проверка"
echo "URL=$URL"
echo "REQUESTS=$REQUESTS"
echo "CONCURRENCY=$CONCURRENCY"
echo "DURATION=$DURATION"

seq 1 "$REQUESTS" |
timeout "${DURATION}s" \
xargs -P "$CONCURRENCY" -I '{}' \
  sh -c '
    CODE=$(
      curl --insecure --silent --output /dev/null \
        --connect-timeout 2 --max-time 5 \
        --write-out "%{http_code}" \
        "$URL/healthz" 2>/dev/null
    )
    RESULT=$?

    if [ "$RESULT" -eq 0 ]
    then
      echo "http_$CODE"
    else
      echo "tls_or_transport_rejected"
    fi
  ' > "$OUTPUT"

echo
echo "Результаты:"
sort "$OUTPUT" |
uniq -c |
sort -nr

echo
echo "OUTPUT=$OUTPUT"
echo "PASS: ограниченная нагрузочная проверка завершена"
