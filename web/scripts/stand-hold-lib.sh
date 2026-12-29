#!/usr/bin/env bash
# Удержание стенда на паузе в gray-check.sh (T-032). Подключается через `source`; ожидает TMPD и HOLD_MAX_MS.
# Правило: пауза считается снятой, а остановка — полученной вовремя, только по подтверждённому состоянию контейнера и
# монотонным часам. HELD (контейнер) сохраняется до подтверждения: по нему выполняется очистка. Проверка — test-stand-hold.sh.
HELD=""; GUARD=""; HELD_FOR=0

now_ms() { local u; read -r u _ </proc/uptime; echo $(( 10#${u/./} * 10 )); }  # монотонные часы
held_ms() { echo $(( $(now_ms) - HELD_AT )); }
# Пауза — вызовом локального Docker API: запуск клиента docker занимает до секунды, и между «отпустить» и «остановить»
# успевали пройти несколько шагов.
engine() { curl -sf --max-time 2 --unix-socket /var/run/docker.sock -X POST "http://docker/containers/$1/$2" >/dev/null; }
engine_inspect() { curl -s --max-time 2 --unix-socket /var/run/docker.sock -w '\n%{http_code}' "http://docker/containers/$1/json"; }
stand_state() {  # контейнер → paused | running | gone (остановлен или удалён) | unknown (Docker не ответил)
  local out; out="$(engine_inspect "$1" 2>/dev/null)"
  case "${out##*$'\n'}" in
    404) echo gone ;;
    200) case "${out}" in
        *'"Paused":true'*) echo paused ;;
        *'"Running":true'*) echo running ;;
        *'"Running":false'*) echo gone ;;
        *) echo unknown ;;
      esac ;;
    *) echo unknown ;;
  esac
}
hold_stand() {  # контейнер стенда; независимый сторож снимает паузу через HOLD_MAX_MS, что бы ни делал тест
  [ -z "${HELD}" ] || return 1
  HELD="$1"; HELD_AT="$(now_ms)"
  ( trap - EXIT TERM INT HUP
    while [ "$(held_ms)" -lt "${HOLD_MAX_MS}" ]; do sleep 0.1; done
    engine "${HELD}" unpause || engine "${HELD}" unpause ) >/dev/null 2>&1 & GUARD=$!
  engine "${HELD}" pause && [ "$(stand_state "${HELD}")" = paused ]
}
# Код 0 — пауза снята (подтверждено) в пределах срока; 1 — иначе. HELD непуст после вызова — снятие НЕ подтверждено:
# сторож не остановлен, следующие прогоны недопустимы.
release_stand() {
  local state
  [ -n "${HELD}" ] || return 0
  engine "${HELD}" unpause || DOCKER_MAX_S=5 docker unpause "${HELD}" >/dev/null 2>&1
  state="$(stand_state "${HELD}")"
  [ "${state}" = running ] || [ "${state}" = gone ] || return 1
  HELD_FOR="$(held_ms)"
  [ -z "${GUARD}" ] || { kill "${GUARD}" 2>/dev/null; wait "${GUARD}" 2>/dev/null; }
  HELD=""; GUARD=""
  [ "${HELD_FOR}" -le "${HOLD_MAX_MS}" ]
}
# Исполнитель записал остановку, пока стенд удержан: строка журнала, затем подтверждённая пауза, затем время.
await_stop_ack() {  # контейнер исполнителя, строка журнала
  while [ "$(held_ms)" -lt "${HOLD_MAX_MS}" ]; do
    if DOCKER_MAX_S=2 docker logs "$1" 2>&1 | grep -qF -- "$2"; then
      [ "$(stand_state "${HELD}")" = paused ] && [ "$(held_ms)" -le "${HOLD_MAX_MS}" ]; return
    fi
    sleep 0.05
  done
  return 1
}
