#!/usr/bin/env bash
# Безопасный вывод журналов лаборатории (ревью PR #6, C4).
#
# Печатает `docker compose logs` всех сервисов, заменяя учебные логин и пароль из локального файла
# секрета на <REDACTED>. Значения секрета не передаются через аргументы командной строки и не
# печатаются. Используется в CI вместо сырого вывода журналов при провале проверок.
#
# Запуск из корня репозитория: bash lab/scripts/safe-logs.sh
set -euo pipefail

SECRET="lab/.secrets/lab_credentials.json"
docker compose -f compose.yaml -f compose.lab.yaml logs --no-color 2>&1 | python3 -c '
import json, sys
values = []
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        data = json.load(fh)
    values = [v for v in (data.get("username"), data.get("password")) if isinstance(v, str) and v]
except (OSError, ValueError):
    pass
values.sort(key=len, reverse=True)
for line in sys.stdin:
    for value in values:
        line = line.replace(value, "<REDACTED>")
    sys.stdout.write(line)
' "${SECRET}"
