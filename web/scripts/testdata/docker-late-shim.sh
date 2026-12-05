#!/usr/bin/env bash
# Тестовая подмена CLI docker для регрессии L4a (web/scripts/test-area-check-interrupt.sh).
#
# Срабатывает один раз за прогон на вызове, аргументы которого совпадают с SHIM_MATCH (расширенное
# регулярное выражение по строке аргументов); остальные вызовы передаются настоящему docker (SHIM_REAL).
# SHIM_FLAG создаётся в момент, когда запрос уже отправлен демону — тест посылает сигнал в этот момент.
#
# SHIM_MODE=split (точная причина L4a, CI 47521056734 и воспроизведение 2026-12-05): `docker run` — это
#   create → attach → start на стороне клиента. Подмена выполняет `docker create` с теми же аргументами,
#   затем пауза SHIM_DELAY_S, затем `docker start -a`. Если клиента убить в паузе, контейнер остаётся в
#   состоянии created: он никогда не завершится, и `--rm` его не удалит.
# SHIM_MODE=late: операция выполняется в отдельной сессии с задержкой SHIM_DELAY_S — демон завершает
#   создание после гибели клиента (сеть или контейнер появляются после очистки). Большая задержка моделирует
#   зависшую операцию (ожидание обработчика истекает).
# SHIM_FAIL_MATCH: каждый вызов, совпадающий с выражением, завершается ошибкой без обращения к демону —
#   отказ чтения состояния Docker (L4a.1).
set -u
real="${SHIM_REAL:?SHIM_REAL: путь к настоящему docker}"
if [ -n "${SHIM_FAIL_MATCH:-}" ] && [[ "$*" =~ ${SHIM_FAIL_MATCH} ]]; then
  echo "shim: внедрённый отказ Docker" >&2
  exit 1
fi
if [ -n "${SHIM_MATCH:-}" ] && [[ "$*" =~ ${SHIM_MATCH} ]] && [ ! -e "${SHIM_FLAG:?}.done" ]; then
  : > "${SHIM_FLAG}.done"
  if [ "${SHIM_MODE:-late}" = split ]; then
    [ "$1" = run ] || { echo "shim: split только для run" >&2; exit 2; }
    shift
    args=(); for a in "$@"; do [ "${a}" = -d ] || args+=("${a}"); done
    id="$("${real}" create "${args[@]}")" || exit 125
    : > "${SHIM_FLAG}"
    sleep "${SHIM_DELAY_S:-2}"
    exec "${real}" start -a "${id}"
  fi
  out="$(mktemp)"
  setsid bash -c 'sleep "$1"; shift; exec "$@"' _ "${SHIM_DELAY_S:-2}" "${real}" "$@" >"${out}" 2>&1 </dev/null &
  child=$!
  : > "${SHIM_FLAG}"
  rc=0; wait "${child}" || rc=$?
  cat "${out}"; rm -f "${out}"
  exit "${rc}"
fi
exec "${real}" "$@"
