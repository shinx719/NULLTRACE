#!/usr/bin/env bash
# Проверка stand-hold-lib.sh без Docker: отказы Docker API и просрочка не превращаются в успех. Код 0 — пройдено.
set -uo pipefail
cd "$(dirname "$0")/../.."
source web/scripts/stand-hold-lib.sh
HOLD_MAX_MS=600; BAD=0; W="$(mktemp -d)"; trap 'rm -rf "${W}"' EXIT
# Модель: состояние — в файле; ENGINE_RC и DOCKER_RC — коды вызовов; LIE=1 — вызов успешен, состояние не изменилось.
engine() {
  [ "$2" = unpause ] && [ "${ENGINE_RC}" -ne 0 ] && return 1
  [ "$2" = unpause ] && [ "${LIE}" = 1 ] && return 0
  if [ "$2" = pause ]; then echo paused >"${W}/state"; else echo running >"${W}/state"; fi
}
docker() {
  case "$1" in
    unpause) [ "${DOCKER_RC}" -eq 0 ] && echo running >"${W}/state"; return "${DOCKER_RC}" ;;
    logs) sleep "${LOG_DELAY}"; echo "job 1 stop requested" ;;
  esac
}
stand_state() { cat "${W}/state"; }
reset() { [ -z "${GUARD}" ] || { kill "${GUARD}"; wait "${GUARD}"; } 2>/dev/null; HELD=""; GUARD=""; ENGINE_RC=0; DOCKER_RC=0; LIE=0; LOG_DELAY=0; }
expect() { if [ "$1" = "$2" ]; then echo "OK:   $3"; else echo "FAIL: $3: ожидалось «$2», получено «$1»"; BAD=1; fi; }
release() { local rc=0; release_stand || rc=$?; echo "${rc}" >"${W}/rc"; }
result() { echo "$(cat "${W}/rc") ${HELD:-нет} $(cat "${W}/state")"; }

reset; hold_stand s1; expect "$? $(cat "${W}/state")" "0 paused" "пауза подтверждена"
release; expect "$(result)" "0 нет running" "снятие паузы подтверждено"
reset; hold_stand s1; ENGINE_RC=1; release; expect "$(result)" "0 нет running" "отказ API, клиент docker снял паузу"
reset; hold_stand s1; ENGINE_RC=1; DOCKER_RC=1; release
expect "$(result)" "1 s1 paused" "оба снятия отказали: провал, контейнер не забыт"
release; expect "$(result)" "1 s1 paused" "повторная очистка знает контейнер и не сообщает успех"
expect "$(hold_stand s2; echo $?)" 1 "новое удержание при неснятом — отказ"
sleep 0.7; ENGINE_RC=0; release; expect "$(result)" "1 нет running" "позднее снятие подтверждено, но срок превышен"
reset; hold_stand s1; LIE=1; release; expect "$(result)" "1 s1 paused" "вызов успешен, а стенд на паузе — провал"
reset; hold_stand s1; echo unknown >"${W}/state"; ENGINE_RC=1; DOCKER_RC=1; release
expect "$(result)" "1 s1 unknown" "Docker недоступен: состояние неизвестно — провал"
reset; hold_stand s1; echo gone >"${W}/state"; ENGINE_RC=1; DOCKER_RC=1; release
expect "$(result)" "0 нет gone" "контейнер удалён: удерживать нечего"
reset; hold_stand s1; sleep 0.9; expect "$(cat "${W}/state")" running "сторож снял паузу сам"
release; expect "$(result)" "1 нет running" "просрочка — провал независимо от сторожа"

reset; hold_stand s1; await_stop_ack ex "job 1 stop requested"; expect "$?" 0 "остановка получена при удержанном стенде"
release; reset; hold_stand s1; LOG_DELAY=0.8; await_stop_ack ex "job 1 stop requested"
expect "$?" 1 "строка журнала прочитана после срока — не засчитывается"
release; reset; hold_stand s1; echo running >"${W}/state"; await_stop_ack ex "job 1 stop requested"
expect "$?" 1 "стенд уже не на паузе — не засчитывается"
release; reset; hold_stand s1; await_stop_ack ex "job 2 stop requested"; expect "$?" 1 "чужая строка — не засчитывается"
release; reset
exit "${BAD}"
