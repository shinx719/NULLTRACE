#!/usr/bin/env bash
# Docker Compose для разработки v0.2.0 (T-024, REQ-117). Из корня worktree v0.2.0:
#   bash scripts/v02dev/dc.sh up --build --detach --wait     # приложение
#   V02DEV_LAB=1 bash scripts/v02dev/dc.sh up --build ...      # приложение + лаборатория
# Перед любой командой проверяет итоговую конфигурацию (compose_guard.py): проект nulltrace-v02dev, теги
# :v02dev, порты 127.0.0.1:28000/28080, секреты в *.secrets-v02dev. При нарушении — отказ без вызова Compose.
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ -n "${COMPOSE_PROJECT_NAME:-}" ] && [ "${COMPOSE_PROJECT_NAME}" != "nulltrace-v02dev" ]; then
  echo "ОТКАЗ: COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME} (ожидается nulltrace-v02dev)" >&2
  exit 1
fi
FILES=(-f compose.yaml -f compose.v02dev.yaml)
if [ "${V02DEV_LAB:-0}" = "1" ]; then
  FILES+=(-f compose.lab.yaml -f compose.lab.v02dev.yaml)
fi
dc() { docker compose -p nulltrace-v02dev "${FILES[@]}" "$@"; }
dc config --format json | python3 scripts/v02dev/compose_guard.py
dc "$@"
