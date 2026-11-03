import json
import os
from urllib.request import Request, urlopen
from urllib.error import HTTPError

url = "http://data-service.pattern-app.svc.cluster.local:8080/results"
body = {
    "job_id": "11111111-1111-4111-8111-111111111111",
    "owner_id": "lab-user",
    "object_sha256": "a" * 64,
    "summary": "Учебная проверка сохранения результата",
}


def send(label, payload, authenticated=True):
    headers = {"Content-Type": "application/json"}
    if authenticated:
        headers["Authorization"] = "Bearer " + os.environ["DATA_API_TOKEN"]
    request = Request(
        url,
        data=json.dumps(payload).encode(),
        headers=headers,
        method="POST",
    )
    try:
        with urlopen(request, timeout=20) as response:
            print(label, response.status, response.read().decode())
    except HTTPError as error:
        print(label, error.code, error.read().decode())


send("Без ключа:", body, authenticated=False)
send("Первая запись:", body)
send("Повтор:", body)
send("Подмена владельца:", {**body, "owner_id": "another-user"})
send("Изменённый результат:", {**body, "summary": "Другой результат"})
