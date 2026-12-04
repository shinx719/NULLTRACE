#!/usr/bin/env bash
# Защита worktree v0.2.0 от случайного запуска Compose с настройками v0.1.0 (T-024, REQ-117).
# Создаёт локальный .env (в .gitignore): Compose читает его автоматически, поэтому даже прямой
# `docker compose build` в этом каталоге использует проект nulltrace-v02dev и теги :v02dev.
#   bash scripts/v02dev/init-env.sh [--lab]
# Существующий .env, созданный не этим скриптом, не перезаписывается.
set -euo pipefail
cd "$(dirname "$0")/../.."
MARK="# nulltrace-v02dev: создано scripts/v02dev/init-env.sh"
if [ -e .env ] && ! head -n1 .env | grep -qxF "${MARK}"; then
  echo "ОТКАЗ: .env уже существует и создан не init-env.sh — не перезаписываю" >&2
  exit 1
fi
FILES="compose.yaml:compose.v02dev.yaml"
if [ "${1:-}" = "--lab" ]; then
  FILES="${FILES}:compose.lab.yaml:compose.lab.v02dev.yaml"
fi
umask 077
{
  echo "${MARK}"
  echo "COMPOSE_PROJECT_NAME=nulltrace-v02dev"
  echo "COMPOSE_FILE=${FILES}"
} > .env
echo "OK:   .env: проект nulltrace-v02dev, файлы ${FILES}"
