#!/usr/bin/env bash
# Docker Compose для разработки v0.2.0 (T-024, REQ-117). Из корня worktree v0.2.0:
#   bash scripts/v02dev/dc.sh up --build --detach --wait     # приложение
#   V02DEV_LAB=1 bash scripts/v02dev/dc.sh up --build ...      # приложение + лаборатория
#   V02DEV_WEB=catalog bash scripts/v02dev/dc.sh up --build ...  # приложение в режиме web (T-027 §8): сокет
#     web-executor области catalog|helpdesk (область поднимает web/scripts/area-check.sh up); с V02DEV_LAB — отказ
# Порядок: итоговая конфигурация строится и проверяется (scripts/v02dev/lib.sh, compose_guard.py config),
# аргументы команды проверяются по разрешённому списку (compose_guard.py args: глобальные флаги -p/-f/
# --project-directory/--env-file/--profile и т. п. запрещены, команды и флаги — только из списка, сервисы —
# только из проверенной конфигурации), затем Compose выполняется ТОЛЬКО с проверенным файлом.
# При любом нарушении — отказ (код 1) без выполнения команды. Не защищает от намеренного обхода
# администратором Docker.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
cd "${V02_ROOT}"
trap v02dev_cleanup EXIT
FILES=(compose.yaml compose.v02dev.yaml)
if [ -n "${V02DEV_WEB:-}" ]; then
  case "${V02DEV_WEB}" in
    catalog | helpdesk) ;;
    *) echo "FAIL: V02DEV_WEB — только catalog или helpdesk" >&2; exit 1 ;;
  esac
  if [ "${V02DEV_LAB:-0}" = "1" ]; then
    echo "FAIL: режимы lab и web взаимоисключающие (T-027 §8)" >&2
    exit 1
  fi
  export V02DEV_WEB
  FILES+=(compose.web.v02dev.yaml)
elif [ "${V02DEV_LAB:-0}" = "1" ]; then
  FILES+=(compose.lab.yaml compose.lab.v02dev.yaml)
fi
v02dev_prepare "${FILES[@]}"
python3 -I scripts/v02dev/compose_guard.py args "${CHECKED}" -- "$@" >/dev/null
rc=0
v02dev_compose "$@" || rc=$?
exit "${rc}"
