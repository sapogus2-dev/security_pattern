#!/usr/bin/env bash
set -u
set -o pipefail

PROJECT_DIR="${PROJECT_DIR:-$HOME/security-pattern}"
GATEWAY_URL="${GATEWAY_URL:-https://192.168.50.11:30080}"
CA_FILE="${CA_FILE:-$PROJECT_DIR/pki/ca.crt}"
CLIENT_CERT="${CLIENT_CERT:-$PROJECT_DIR/pki/valid-client.crt}"
CLIENT_KEY="${CLIENT_KEY:-$PROJECT_DIR/pki/valid-client.key}"
REPORT_DIR="${REPORT_DIR:-$PROJECT_DIR/reports}"
REPORT_FILE="$REPORT_DIR/final-pattern-check-$(date +%Y%m%d-%H%M%S).log"

mkdir -p "$REPORT_DIR"

exec > >(tee "$REPORT_FILE") 2>&1

PASS_COUNT=0
FAIL_COUNT=0

pass() {
    echo "PASS: $*"
    PASS_COUNT=$((PASS_COUNT + 1))
}

fail() {
    echo "FAIL: $*"
    FAIL_COUNT=$((FAIL_COUNT + 1))
}

section() {
    echo
    echo "============================================================"
    echo "$*"
    echo "============================================================"
}

wait_for_db_status() {
    local job_id="$1"
    local expected="$2"
    local attempt
    local status

    for attempt in $(seq 1 36)
    do
        status=$(
            sudo k3s kubectl -n pattern-data exec db1-s2-0 -- \
              psql -U pattern_admin -d security_pattern \
              -Atc "SELECT status
                    FROM jobs
                    WHERE job_id='$job_id'::uuid;" \
              2>/dev/null |
            tr -d '\r'
        )

        if [ "$status" = "$expected" ]
        then
            return 0
        fi

        echo "Ожидание статуса $expected: попытка $attempt, сейчас: ${status:-нет записи}"
        sleep 5
    done

    return 1
}

cd "$PROJECT_DIR" || exit 1

section "1. Наличие файлов сертификатов"

for file in "$CA_FILE" "$CLIENT_CERT" "$CLIENT_KEY"
do
    if [ -s "$file" ]
    then
        pass "Файл существует: $file"
    else
        fail "Файл отсутствует: $file"
    fi
done

section "2. Состояние узлов Kubernetes"

sudo k3s kubectl get nodes -o wide

NOT_READY_NODES=$(
    sudo k3s kubectl get nodes \
      --no-headers |
    awk '$2 != "Ready" {print $1 ":" $2}'
)

if [ -z "$NOT_READY_NODES" ]
then
    pass "Все узлы имеют статус Ready"
else
    fail "Обнаружены неготовые узлы: $NOT_READY_NODES"
fi

section "3. Состояние рабочих Pod"

sudo k3s kubectl get pods -A -o wide

BAD_PODS=$(
    sudo k3s kubectl get pods -A \
      --no-headers |
    awk '
      $4 != "Running" &&
      $4 != "Completed" &&
      $4 != "Succeeded" {
          print $1 "/" $2 ":" $4
      }
    '
)

if [ -z "$BAD_PODS" ]
then
    pass "Все Pod находятся в допустимом состоянии"
else
    fail "Проблемные Pod: $BAD_PODS"
fi

section "4. Проверка Gateway с валидным сертификатом"

HEALTH_RESPONSE=$(
    curl --fail-with-body --silent --show-error \
      --connect-timeout 5 \
      --max-time 20 \
      --cacert "$CA_FILE" \
      --cert "$CLIENT_CERT" \
      --key "$CLIENT_KEY" \
      "$GATEWAY_URL/healthz" \
      2>&1
)
HEALTH_EXIT=$?

printf '%s\n' "$HEALTH_RESPONSE"

if [ "$HEALTH_EXIT" -eq 0 ] &&
   printf '%s' "$HEALTH_RESPONSE" |
   grep -q '"status":"ok"'
then
    pass "Gateway доступен валидному клиенту"
else
    fail "Gateway не прошёл healthz"
fi

section "5. Проверка обязательного клиентского сертификата"

NO_CERT_RESPONSE=$(
    curl --cacert "$CA_FILE" \
      --silent \
      --show-error \
      --connect-timeout 5 \
      --max-time 15 \
      "$GATEWAY_URL/healthz" \
      2>&1
)
NO_CERT_EXIT=$?

printf '%s\n' "$NO_CERT_RESPONSE"
printf 'curl_exit=%s\n' "$NO_CERT_EXIT"

if [ "$NO_CERT_EXIT" -ne 0 ] &&
   printf '%s' "$NO_CERT_RESPONSE" |
   grep -qiE 'certificate required|alert certificate'
then
    pass "Запрос без клиентского сертификата отклонён"
else
    fail "Запрос без сертификата не был корректно отклонён"
fi

section "6. Проверка RBAC"

JOB_MANAGER_CREATE=$(
    sudo k3s kubectl auth can-i create jobs.batch \
      --as=system:serviceaccount:pattern-app:job-manager \
      -n pattern-exec
)

ADMISSION_CREATE=$(
    sudo k3s kubectl auth can-i create jobs.batch \
      --as=system:serviceaccount:pattern-app:admission \
      -n pattern-exec
)

GATEWAY_CREATE=$(
    sudo k3s kubectl auth can-i create jobs.batch \
      --as=system:serviceaccount:pattern-app:gateway \
      -n pattern-exec
)

echo "job-manager create jobs: $JOB_MANAGER_CREATE"
echo "admission create jobs: $ADMISSION_CREATE"
echo "gateway create jobs: $GATEWAY_CREATE"

if [ "$JOB_MANAGER_CREATE" = "yes" ] &&
   [ "$ADMISSION_CREATE" = "no" ] &&
   [ "$GATEWAY_CREATE" = "no" ]
then
    pass "RBAC соответствует разделению обязанностей"
else
    fail "RBAC не соответствует ожидаемой модели"
fi

section "7. Валидное задание"

VALID_RESPONSE=$(
    curl --fail-with-body --silent --show-error \
      --connect-timeout 5 \
      --max-time 30 \
      --cacert "$CA_FILE" \
      --cert "$CLIENT_CERT" \
      --key "$CLIENT_KEY" \
      -X POST "$GATEWAY_URL/jobs" \
      -H "Content-Type: application/json" \
      --data '{
        "content_type":"text/plain",
        "content":"Final pattern verification."
      }' \
      2>&1
)
VALID_EXIT=$?

printf '%s\n' "$VALID_RESPONSE"

if [ "$VALID_EXIT" -ne 0 ]
then
    fail "API не принял валидное задание"
    VALID_JOB_ID=""
    VALID_JOB_NAME=""
else
    VALID_JOB_ID=$(
        printf '%s' "$VALID_RESPONSE" |
        python3 -c '
import json
import sys
print(json.load(sys.stdin)["job_id"])
' 2>/dev/null
    )

    VALID_JOB_NAME=$(
        printf '%s' "$VALID_RESPONSE" |
        python3 -c '
import json
import sys
print(json.load(sys.stdin)["executor"])
' 2>/dev/null
    )

    if [ -n "$VALID_JOB_ID" ] && [ -n "$VALID_JOB_NAME" ]
    then
        pass "Валидное задание принято: $VALID_JOB_ID"
    else
        fail "Ответ валидного задания имеет неверный формат"
    fi
fi

if [ -n "${VALID_JOB_ID:-}" ]
then
    if sudo k3s kubectl -n pattern-exec wait \
         --for=condition=complete \
         "job/$VALID_JOB_NAME" \
         --timeout=180s
    then
        pass "Kubernetes Job валидного задания завершён"
    else
        fail "Kubernetes Job валидного задания не завершился"
    fi

    sleep 5

    VALID_DB_RESULT=$(
        sudo k3s kubectl -n pattern-data exec db1-s2-0 -- \
          psql -U pattern_admin -d security_pattern \
          -Atc "SELECT j.status || '|' ||
                       CASE WHEN d.job_id IS NULL THEN 'false' ELSE 'true' END
                FROM jobs j
                LEFT JOIN documents d ON d.job_id=j.job_id
                WHERE j.job_id='$VALID_JOB_ID'::uuid;" \
          2>/dev/null |
        tr -d '\r'
    )

    echo "DB result: $VALID_DB_RESULT"

    if [ "$VALID_DB_RESULT" = "completed|true" ]
    then
        pass "Результат валидного задания сохранён"
    else
        fail "Результат валидного задания не подтверждён"
    fi

    sudo k3s kubectl -n pattern-data exec db1-s2-0 -- \
      psql -U pattern_admin -d security_pattern \
      -c "SELECT event_type,
                 delivered,
                 payload->>'source' AS source,
                 payload->>'decision' AS decision,
                 payload->>'reason' AS reason
          FROM audit_outbox
          WHERE aggregate_id='$VALID_JOB_ID'
          ORDER BY event_id;"
fi

section "8. Невалидный тип содержимого"

INVALID_BODY_FILE=$(mktemp)

INVALID_STATUS=$(
    curl --silent \
      --show-error \
      --connect-timeout 5 \
      --max-time 30 \
      --cacert "$CA_FILE" \
      --cert "$CLIENT_CERT" \
      --key "$CLIENT_KEY" \
      -X POST "$GATEWAY_URL/jobs" \
      -H "Content-Type: application/json" \
      --data '{
        "content_type":"application/json",
        "content":"Invalid content type verification."
      }' \
      --output "$INVALID_BODY_FILE" \
      --write-out '%{http_code}' \
      2>/dev/null
)

cat "$INVALID_BODY_FILE"
echo

if [ "$INVALID_STATUS" = "415" ]
then
    pass "Невалидный тип объекта отклонён HTTP 415"
else
    fail "Ожидался HTTP 415, получен HTTP $INVALID_STATUS"
fi

rm -f "$INVALID_BODY_FILE"

section "9. Попытка сетевого доступа Executor"

ATTACK_RESPONSE=$(
    curl --fail-with-body --silent --show-error \
      --connect-timeout 5 \
      --max-time 30 \
      --cacert "$CA_FILE" \
      --cert "$CLIENT_CERT" \
      --key "$CLIENT_KEY" \
      -X POST "$GATEWAY_URL/jobs" \
      -H "Content-Type: application/json" \
      --data '{
        "content_type":"text/plain",
        "content":"LAB_ATTACK_SOCKET"
      }' \
      2>&1
)
ATTACK_EXIT=$?

printf '%s\n' "$ATTACK_RESPONSE"

if [ "$ATTACK_EXIT" -eq 0 ]
then
    ATTACK_JOB_ID=$(
        printf '%s' "$ATTACK_RESPONSE" |
        python3 -c '
import json
import sys
print(json.load(sys.stdin)["job_id"])
' 2>/dev/null
    )
else
    ATTACK_JOB_ID=""
fi

if [ -n "$ATTACK_JOB_ID" ]
then
    pass "Контролируемое атакующее задание принято: $ATTACK_JOB_ID"

    if wait_for_db_status "$ATTACK_JOB_ID" "failed"
    then
        pass "Атакующее задание переведено в failed"
    else
        fail "Атакующее задание не перешло в failed"
    fi

    ATTACK_DB_RESULT=$(
        sudo k3s kubectl -n pattern-data exec db1-s2-0 -- \
          psql -U pattern_admin -d security_pattern \
          -Atc "SELECT j.status || '|' ||
                       CASE WHEN d.job_id IS NULL THEN 'false' ELSE 'true' END
                FROM jobs j
                LEFT JOIN documents d ON d.job_id=j.job_id
                WHERE j.job_id='$ATTACK_JOB_ID'::uuid;" \
          2>/dev/null |
        tr -d '\r'
    )

    ATTACK_REASON=$(
        sudo k3s kubectl -n pattern-data exec db1-s2-0 -- \
          psql -U pattern_admin -d security_pattern \
          -Atc "SELECT COALESCE(payload->>'reason','')
                FROM audit_outbox
                WHERE aggregate_id='$ATTACK_JOB_ID'
                  AND event_type='execution_failed'
                ORDER BY event_id DESC
                LIMIT 1;" \
          2>/dev/null |
        tr -d '\r'
    )

    echo "Attack DB result: $ATTACK_DB_RESULT"
    echo "Attack reason: $ATTACK_REASON"

    if [ "$ATTACK_DB_RESULT" = "failed|false" ] &&
       [ "$ATTACK_REASON" = "seccomp_socket_denied" ]
    then
        pass "Seccomp заблокировал сетевой вызов Executor"
    else
        fail "Не подтверждено блокирование seccomp_socket_denied"
    fi
else
    fail "Не удалось получить job_id атакующего задания"
fi

section "10. Audit Bus"

JETSTREAM_RESPONSE=$(
    sudo k3s kubectl -n pattern-observability exec \
      audit-bus-s3-0 -- \
      wget -qO- \
      'http://127.0.0.1:8222/healthz?js-enabled=true&js-server-only=true' \
      2>&1
)

printf '%s\n' "$JETSTREAM_RESPONSE"

if printf '%s' "$JETSTREAM_RESPONSE" |
   grep -q '"status":"ok"'
then
    pass "NATS JetStream работает"
else
    fail "NATS JetStream не прошёл проверку"
fi

section "11. Dashboard"

DASHBOARD_RESPONSE=$(
    curl --fail-with-body --silent --show-error \
      --connect-timeout 5 \
      --max-time 15 \
      http://192.168.50.13:30090/healthz \
      2>&1
)
DASHBOARD_EXIT=$?

printf '%s\n' "$DASHBOARD_RESPONSE"

if [ "$DASHBOARD_EXIT" -eq 0 ] &&
   printf '%s' "$DASHBOARD_RESPONSE" |
   grep -q '"status":"ok"'
then
    pass "Security Dashboard работает"
else
    fail "Security Dashboard не прошёл healthz"
fi

section "Итог"

echo "PASS: $PASS_COUNT"
echo "FAIL: $FAIL_COUNT"
echo "REPORT: $REPORT_FILE"

if [ "$FAIL_COUNT" -eq 0 ]
then
    echo "FINAL RESULT: PATTERN CHECK PASSED"
    exit 0
else
    echo "FINAL RESULT: PATTERN CHECK FAILED"
    exit 1
fi
