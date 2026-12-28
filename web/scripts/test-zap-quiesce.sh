#!/usr/bin/env bash
# T-028 ZAP-09: решение area-check.sh check перед п. 5a — трафик через web-zap отправляется только после ответа
# исполнителя `QUIESCED True <instance>`. Регрессия: активный прогон после retire (ping.available = false,
# quiesced = false) — подтверждения нет, пакет проверок через прокси не запускается.
# Без Docker: функция zap_quiesce извлекается из area-check.sh, executor_query подменяется.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
script="${here}/area-check.sh"
eval "$(sed -n '/^zap_quiesce() {/,/^}/p' "${script}")"
declare -F zap_quiesce >/dev/null || { echo "FAIL: zap_quiesce не найдена в area-check.sh"; exit 1; }

ZAP_QUIESCE_WAIT_S=1
INST="0b7c3f4e-1d2a-4c5b-9e8f-7a6b5c4d3e2f"
state="$(mktemp)"; trap 'rm -f "${state}"' EXIT
sleep() { :; }
fail=0

expect() {  # ожидаемый код, описание
  local rc=0 out
  out="$(zap_quiesce executor catalog)" || rc=$?
  if [ "${rc}" -eq "$1" ]; then echo "OK:   $2"; else echo "FAIL: $2 (код ${rc}: ${out})"; fail=1; fi
}

# Активный прогон, retire: ping.available = false (прежний критерий ZAP-06 выполнен), quiesced = false.
executor_query() {
  case "$2" in
    available) echo "AVAILABLE False ${INST}" ;;
    quiesced) echo "QUIESCED False ${INST}" ;;
    *) echo "UNEXPECTED $2" ;;
  esac
}
expect 1 "активный прогон после retire: available=false трафик не разрешает (ZAP-09)"

executor_query() { [ "$2" = quiesced ] && echo "QUIESCED True ${INST}"; }
expect 0 "quiesced=true — трафик разрешён"

echo 0 >"${state}"
executor_query() {  # прогон заканчивается, флаг возвращается — подтверждение со второй попытки
  local n; n="$(cat "${state}")"; echo $((n + 1)) >"${state}"
  if [ "${n}" -eq 0 ]; then echo "QUIESCED False ${INST}"; else echo "QUIESCED True ${INST}"; fi
}
expect 0 "подтверждение после окончания прогона (ожидание ≤ ZAP_QUIESCE_WAIT_S)"

executor_query() { echo "EXEC_FAILED"; }
expect 1 "сбой запроса — трафика нет"
executor_query() { echo "QUIESCED True None"; }
expect 1 "ответ без instance — трафика нет"
executor_query() { echo "QUIESCED True ${INST} extra"; }
expect 1 "лишнее в ответе — трафика нет"

# Пакет проверок через прокси запускается только внутри ветки успешного zap_quiesce.
if grep -B2 'probe.py batch' "${script}" | grep -q 'if qout="$(zap_quiesce '; then
  echo "OK:   п. 5a: пакет проверок через web-zap — только после zap_quiesce"
else
  echo "FAIL: п. 5a: пакет проверок через web-zap не защищён zap_quiesce"; fail=1
fi

[ "${fail}" -eq 0 ] && echo "TEST-ZAP-QUIESCE: ПРОЙДЕН" || { echo "TEST-ZAP-QUIESCE: НЕ ПРОЙДЕН"; exit 1; }
