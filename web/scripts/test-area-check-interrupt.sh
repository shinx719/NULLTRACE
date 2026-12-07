#!/usr/bin/env bash
# Регрессия L4a (T-027): прерывание `area-check.sh check` в момент, когда запрос к Docker уже отправлен, а
# операция ещё не завершена, не оставляет временных ресурсов.
#
#   bash web/scripts/test-area-check-interrupt.sh      # из корня репозитория, на хосте Docker; образы — build
#
# Причина L4a: сигнал группе процессов убивает CLI docker, обработчик EXIT удаляет ресурсы сразу, а демон
# завершает начатую операцию позже (контейнер «приманки» или сеть создаются после очистки; одноразовый
# зонд ещё подключён к контрольной сети, и `docker network rm` отказывает). Детерминированная модель:
# подмена docker (testdata/docker-late-shim.sh) выполняет выбранную операцию в отдельной сессии с задержкой
# и сигналом не прерывается; сигнал отправляется ровно в момент «запрос отправлен».
#
# Случаи (каждый для INT и TERM, точные коды 130/143): клиент одноразового зонда убит между create и start
# (точная причина L4a, установлена по журналу событий Docker); отложенное создание контрольной сети и «приманки».
# Отрицательные (L4a.1, L4a.2) — очистка не подтверждена → код 3, файл диагностики, подтверждения нет, `check`
# отказывает (2) до восстановления; преждевременный `cleanup` (операция ещё выполняется) файл не снимает:
# ожидание начатой операции истекло; операция прервана тайм-аутом (снимается только при перезапуске демона или явном
# решении оператора AREA_CHECK_ACK_UNCONFIRMED); отказ чтения Docker при удалении временных ресурсов проверки
# (сетевые проверки пройдены, но подтверждение не публикуется). L4a.3: маркер pending не записан — check не начинает
# изменяющих операций; доступ восстановлен — check проходит; файл диагностики не записан — маркер pending остаётся и
# check/arm отказывают до cleanup; SIGKILL во время операции и удалённый файл блокировки — cleanup не снимает маркер,
# пока операция прогона выполняется; отказ чтения Docker в cleanup — маркер сохраняется, остаток «ошибка чтения».
# L4a.4: обёртка операции убита до op-end и до строки timeout: — процессов и ресурсов нет, но cleanup маркер не
# снимает (только AREA_CHECK_ACK_UNCONFIRMED); поддельные маркеры (нет полей, pid не из имени, другая конечная точка,
# тайм-аут при работающем исходном демоне, текущий демон запущен до прогона) — отказ; корректный маркер без операций —
# снимается; AREA_CHECK_RUNS, AREA_CHECK_SERIAL и унаследованный дескриптор 9 не обходят сериализацию.
# Review #9: самостоятельный up, убитый во время compose up, оставляет маркер с журналом — cleanup не снимает его без
# решения оператора (A); в критических случаях проверяются причины отказов, а не только коды (F).
# Проверяются только ресурсы с меткой теста и процессы «канарейки»;
# область catalog поднимается и удаляется этим скриптом. AREA_CHECK — проверяемый скрипт (для «до/после»).
set -euo pipefail
cd "$(dirname "$0")/../.."
AREA_CHECK="${AREA_CHECK:-web/scripts/area-check.sh}"
SHIM="$(pwd)/web/scripts/testdata/docker-late-shim.sh"
TEST_LABEL="org.nulltrace.test=area-check"
CANARY_RE='probe\.py serve [0-9]+ NTCANARY'
DELAY=3
WORK="$(mktemp -d)"
REAL_DOCKER="$(command -v docker)"
FAILS=0
ATTEST="web/.attest-v02dev/catalog.json"

finish() {
  local rc=$?
  set +e
  bash web/scripts/area-check.sh cleanup >/dev/null 2>&1
  rm -rf "${WORK}"
  exit "${rc}"
}
trap finish EXIT

test_leftovers() {
  docker ps -aq --filter "label=${TEST_LABEL}" | sed 's/^/container /'
  docker network ls -q --filter "label=${TEST_LABEL}" | sed 's/^/network /'
  pgrep -f "${CANARY_RE}" | sed 's/^/canary pid /' || true
}
markers() { find web/.attest-v02dev -maxdepth 1 -name 'unclean-*.txt' 2>/dev/null || true; }
pending() { find web/.attest-v02dev -maxdepth 1 -name 'pending-*.txt' 2>/dev/null || true; }
launch() {  # журнал, переменные окружения... — команда (LAUNCH_ARGS, по умолчанию check catalog) в отдельной группе
  local log="$1"; shift  # процессов (как selftest-interrupt)
  # shellcheck disable=SC2086 # LAUNCH_ARGS — аргументы area-check через пробел
  env SHIM_REAL="${REAL_DOCKER}" PATH="${WORK}/bin:${PATH}" "$@" \
    setsid python3 -c 'import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.execvp("bash", ["bash", *sys.argv[1:]])' \
    "${AREA_CHECK}" ${LAUNCH_ARGS:-check catalog} >"${log}" 2>&1 &
}
wait_flag() {  # флаг, pid — дождаться момента «запрос отправлен» (≤ 60 с)
  for _ in $(seq 1 600); do [ -e "$1" ] && return 0; kill -0 "$2" 2>/dev/null || return 1; sleep 0.1; done
  return 1
}

mkdir -p "${WORK}/bin"
ln -s "${SHIM}" "${WORK}/bin/docker"
bash web/scripts/area-check.sh cleanup >/dev/null
bash web/scripts/area-check.sh up catalog >/dev/null

run_case() {  # имя, сигнал, режим подмены (split|late), регулярное выражение операции
  local what="$1" sig="$2" mode="$3" match="$4" pid rc want left flag="${WORK}/flag-$1-$2"
  want=130; [ "${sig}" = INT ] || want=143
  rm -f "${flag}" "${flag}.done"
  launch "${WORK}/log-${what}-${sig}" SHIM_MODE="${mode}" SHIM_MATCH="${match}" SHIM_FLAG="${flag}" SHIM_DELAY_S="${DELAY}"
  pid=$!
  if ! wait_flag "${flag}" "${pid}"; then
    echo "FAIL: ${what} ${sig}: операция не наступила"; sed 's/^/      /' "${WORK}/log-${what}-${sig}"
    FAILS=$((FAILS + 1)); wait "${pid}" || true; return
  fi
  kill -s "${sig}" -- "-${pid}" 2>/dev/null || true
  rc=0; wait "${pid}" || rc=$?
  sleep $((DELAY + 3))  # отложенная операция заведомо завершилась
  left="$(test_leftovers)"
  if [ -z "${left}" ] && [ "${rc}" -eq "${want}" ]; then
    echo "OK:   ${what}: прерывание ${sig} (код ${rc}) — временных ресурсов не осталось"
  else
    echo "FAIL: ${what}: прерывание ${sig} (код ${rc}, ожидался ${want}), остатки: $(echo ${left:-нет})"
    FAILS=$((FAILS + 1))
    docker ps -aq --filter "label=${TEST_LABEL}" | xargs -r docker rm -f >/dev/null 2>&1 || true
    docker network ls -q --filter "label=${TEST_LABEL}" | xargs -r docker network rm >/dev/null 2>&1 || true
    pkill -f "${CANARY_RE}" || true
  fi
}

for sig in INT TERM; do
  # Точная причина L4a: клиент `docker run --rm` убит между create и start (контейнер created).
  run_case probe-created-ctl "${sig}" split '^run --rm .*--network nt-v02dev-areacheck-[0-9]+-ctl '
  run_case probe-created-decoy "${sig}" split '^run --rm .*--network nt-v02dev-areacheck-[0-9]+-decoy '
  # Демон завершает создание после гибели клиента.
  run_case late-ctl-network "${sig}" late '^network create --internal .*-ctl$'
  run_case late-decoy "${sig}" late '^run -d --name nt-v02dev-areacheck-[0-9]+-decoy '
done

# --- L4a.1: очистка не подтверждена — код 3, диагностика, аннулирование, отказ check до cleanup ----------------
cleanup_keeps() {  # имя, описание, [переменные окружения...] — cleanup НЕ снимает диагностику (код ≠ 0, файл на месте)
  local what="$1" why="$2" rcp=0; shift 2
  env "$@" bash web/scripts/area-check.sh cleanup >"${WORK}/log-${what}-early" 2>&1 || rcp=$?
  if [ "${rcp}" -ne 0 ] && [ -n "$(markers)" ]; then
    echo "OK:   ${what}: cleanup ${why} — диагностика сохранена (код ${rcp})"
  else
    echo "FAIL: ${what}: cleanup ${why} снял диагностику (код ${rcp})"; FAILS=$((FAILS + 1))
  fi
}
unclean_case() {  # имя, код прогона, журнал, ожидание отложенной операции (с), [pid держателя], [ACK] — проверки
  local what="$1" rc="$2" log="$3" settle="$4" holder="${5:-}" ack="${6:-}" m rc2 rc3 run
  m="$(markers)"
  if [ "${rc}" -eq 3 ] && [ -n "${m}" ] && grep -q "ОЧИСТКА НЕ ПОДТВЕРЖДЕНА" "${log}" && [ ! -e "${ATTEST}" ] \
      && grep -q "причина:" ${m}; then
    echo "OK:   ${what}: код 3, диагностика $(basename ${m}), подтверждения catalog нет"
  else
    echo "FAIL: ${what}: код ${rc} (ожидался 3), диагностика: ${m:-нет}, подтверждение: $([ -e "${ATTEST}" ] && echo есть || echo нет)"
    sed 's/^/      /' "${log}" | tail -n 5; FAILS=$((FAILS + 1))
  fi
  rc2=0; bash web/scripts/area-check.sh check catalog >"${WORK}/log-${what}-refuse" 2>&1 || rc2=$?
  if [ "${rc2}" -eq 2 ] && grep -q "очистка прежней проверки не подтверждена" "${WORK}/log-${what}-refuse"; then
    echo "OK:   ${what}: check отказывает до cleanup (код 2)"
  else
    echo "FAIL: ${what}: check до cleanup — код ${rc2} (ожидался 2)"; FAILS=$((FAILS + 1))
  fi
  # Преждевременный cleanup: отложенная операция или держатель блокировки ещё работают.
  if [ -n "${holder}" ] || [ "${settle}" -gt 0 ]; then cleanup_keeps "${what}" "до завершения операции"; fi
  sleep "${settle}"
  if [ -n "${holder}" ]; then pkill -P "${holder}" 2>/dev/null || true; kill "${holder}" 2>/dev/null || true; wait "${holder}" 2>/dev/null || true; fi
  run="$(sed -n 's/^run: //p' $(markers) | head -n 1)"
  if [ -n "${ack}" ]; then cleanup_keeps "${what}" "без перезапуска демона и без решения оператора"; fi
  rc3=0; env ${ack:+AREA_CHECK_ACK_UNCONFIRMED="${run}"} bash web/scripts/area-check.sh cleanup >/dev/null 2>&1 || rc3=$?
  left="$(test_leftovers; markers | sed 's/^/marker /')"
  if [ "${rc3}" -eq 0 ] && [ -z "${left}" ]; then
    echo "OK:   ${what}: cleanup${ack:+ (AREA_CHECK_ACK_UNCONFIRMED)} восстановил: остатков и диагностики нет"
  else
    echo "FAIL: ${what}: cleanup — код ${rc3}, остатки: $(echo ${left:-нет})"; FAILS=$((FAILS + 1))
  fi
  bash web/scripts/area-check.sh up catalog >/dev/null  # cleanup удаляет и области
}

# 1. Ожидание начатой операции истекло. Операция docker внутри подстановки команды держит её канал, и оболочка
#    сама ждёт её завершения до обработчика — такая операция завершается штатно (случаи выше). Предел ожидания
#    срабатывает для операции, не связанной с оболочкой каналом; модель — внешний держатель разделяемой блокировки
#    прогона (/tmp/<TMP>.lock, TMP = nt-v02dev-areacheck-<pid>) на 60 с при ожидании 3 с.
launch "${WORK}/log-wait" AREA_CHECK_LOCK_WAIT_S=3
pid=$!
for _ in $(seq 1 600); do pgrep -f "${CANARY_RE}" >/dev/null && break; kill -0 "${pid}" 2>/dev/null || break; sleep 0.1; done
if pgrep -f "${CANARY_RE}" >/dev/null; then
  flock -s "/tmp/nt-v02dev-areacheck-${pid}.lock" sleep 60 & holder=$!
  sleep 0.5
  kill -s INT -- "-${pid}" 2>/dev/null || true
  rc=0; wait "${pid}" || rc=$?
  unclean_case lock-wait-timeout "${rc}" "${WORK}/log-wait" 0 "${holder}"
else
  echo "FAIL: lock-wait-timeout: проверка не дошла до «канарейки»"; FAILS=$((FAILS + 1)); wait "${pid}" || true
fi

# 2. Операция прервана тайм-аутом (2 с), демон создаёт контрольную сеть позже (через 6 с): не подтверждение.
flag="${WORK}/flag-optimeout"; rm -f "${flag}" "${flag}.done"
launch "${WORK}/log-optimeout" SHIM_MODE=late SHIM_MATCH='^network create --internal .*-ctl$' \
  SHIM_FLAG="${flag}" SHIM_DELAY_S=6 AREA_CHECK_DOCKER_TIMEOUT_S=2
pid=$!; rc=0; wait "${pid}" || rc=$?
unclean_case op-timeout "${rc}" "${WORK}/log-optimeout" 8 "" ack

# 3. Отказ чтения Docker при удалении временных ресурсов; сетевые проверки пройдены, подтверждение не публикуется.
launch "${WORK}/log-readfail" SHIM_FAIL_MATCH='^ps -aq --filter label=org\.nulltrace\.(run|check)='
pid=$!; rc=0; wait "${pid}" || rc=$?
if grep -q "сетевых проверок: [0-9]*, нарушений: 0, неопределённых: 0" "${WORK}/log-readfail"     && grep -q "подтверждение не публикуется" "${WORK}/log-readfail"     && ! grep -q "границы области catalog подтверждены" "${WORK}/log-readfail"; then
  echo "OK:   read-fail: сетевые проверки пройдены, подтверждение не опубликовано до подтверждённой очистки"
else
  echo "FAIL: read-fail: ожидалась успешная сетевая часть без публикации"; sed 's/^/      /' "${WORK}/log-readfail" | tail -n 5
  FAILS=$((FAILS + 1))
fi
unclean_case read-fail "${rc}" "${WORK}/log-readfail" 0

# --- L4a.3: постоянный маркер незавершённой операции ------------------------------------------------------------
AUD="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"; PLAN="sha256:$(printf plan | sha256sum | cut -d' ' -f1)"
expect_rc() {  # ожидаемый код, описание, команда...
  local want="$1" what="$2" got=0; shift 2
  "$@" >"${WORK}/log-l4a3" 2>&1 || got=$?
  if [ "${got}" -eq "${want}" ]; then echo "OK:   ${what} (код ${got})"
  else echo "FAIL: ${what}: код ${got}, ожидался ${want}"; sed 's/^/      /' "${WORK}/log-l4a3" | tail -n 4; FAILS=$((FAILS + 1)); fi
}
# Причина отказа последней команды expect_rc (review #9 F: проверяются причины, а не только коды).
in_log() { if grep -q -- "$2" "${WORK}/log-l4a3"; then echo "OK:   $1"; else echo "FAIL: $1: нет «$2»"; FAILS=$((FAILS + 1)); fi; }
REFUSE_CHECK="очистка прежней проверки не подтверждена"
REFUSE_ARM="очистка не подтверждена или операция не завершена"
expect_rc 2 "pending-write: маркер не записан — check не начинает" env AREA_CHECK_FAULT=pending bash web/scripts/area-check.sh check catalog
left="$(test_leftovers; markers | sed 's/^/marker /'; pending | sed 's/^/pending /')"
if [ -z "${left}" ] && [ ! -e "${ATTEST}" ] && grep -q "изменяющие операции Docker не начинаются" "${WORK}/log-l4a3"; then
  echo "OK:   pending-write: временных ресурсов, маркеров и подтверждения нет"
else echo "FAIL: pending-write: остатки: $(echo ${left:-нет})"; FAILS=$((FAILS + 1)); fi
expect_rc 0 "pending-write: доступ восстановлен — check проходит" bash web/scripts/area-check.sh check catalog

# Файл диагностики не записан: маркер pending остаётся, отказ сохраняется между запусками.
launch "${WORK}/log-uwrite" SHIM_FAIL_MATCH='^ps -aq --filter label=org\.nulltrace\.(run|check)=' AREA_CHECK_FAULT=unclean-write
pid=$!; rc=0; wait "${pid}" || rc=$?
if [ "${rc}" -eq 3 ] && [ -z "$(markers)" ] && [ -n "$(pending)" ] && grep -q "сохраняется маркер" "${WORK}/log-uwrite"; then
  echo "OK:   unclean-write: код 3, файл диагностики не записан, маркер $(basename "$(pending)") сохранён"
else echo "FAIL: unclean-write: код ${rc}, диагностика: $(markers) pending: $(pending)"; FAILS=$((FAILS + 1)); fi
expect_rc 2 "unclean-write: check отказывает до cleanup" bash web/scripts/area-check.sh check catalog
in_log "unclean-write: причина отказа check" "${REFUSE_CHECK}"
expect_rc 2 "unclean-write: arm отказывает до cleanup" bash web/scripts/area-check.sh arm catalog execute "${AUD}" "${PLAN}"
in_log "unclean-write: причина отказа arm" "${REFUSE_ARM}"
expect_rc 0 "unclean-write: cleanup снимает маркер (прогон завершён, тайм-аутов нет)" bash web/scripts/area-check.sh cleanup
[ -z "$(pending)" ] || { echo "FAIL: unclean-write: маркер остался после cleanup"; FAILS=$((FAILS + 1)); }
bash web/scripts/area-check.sh up catalog >/dev/null

# SIGKILL во время отложенной операции; файл блокировки прогона удалён — это не доказательство завершения.
flag="${WORK}/flag-kill"; rm -f "${flag}" "${flag}.done"
launch "${WORK}/log-kill" SHIM_MODE=late SHIM_MATCH='^network create --internal .*-ctl$' SHIM_FLAG="${flag}" SHIM_DELAY_S=45
pid=$!
if wait_flag "${flag}" "${pid}"; then
  kill -KILL "${pid}"; wait "${pid}" 2>/dev/null || true
  rm -f "/tmp/nt-v02dev-areacheck-${pid}.lock"
  if [ -n "$(pending)" ]; then echo "OK:   kill: после SIGKILL маркер $(basename "$(pending)") на месте"
  else echo "FAIL: kill: маркера pending нет"; FAILS=$((FAILS + 1)); fi
  expect_rc 2 "kill: check отказывает" bash web/scripts/area-check.sh check catalog
  in_log "kill: причина отказа check" "${REFUSE_CHECK}"
  rc=0; bash web/scripts/area-check.sh cleanup >"${WORK}/log-kill-early" 2>&1 || rc=$?
  if [ "${rc}" -ne 0 ] && [ -n "$(pending)" ] && grep -q "ещё выполняется" "${WORK}/log-kill-early"; then
    echo "OK:   kill: файл блокировки удалён, операция идёт — cleanup маркер не снимает (код ${rc})"
  else echo "FAIL: kill: преждевременный cleanup — код ${rc}, маркер: $(pending)"; FAILS=$((FAILS + 1)); fi
  sleep 50  # отложенная операция завершилась (cleanup выше сам занимает время: удаление областей)
  rc=0; env SHIM_REAL="${REAL_DOCKER}" PATH="${WORK}/bin:${PATH}" SHIM_FAIL_MATCH='^ps -aq --filter label=org\.nulltrace\.test=' \
    bash web/scripts/area-check.sh cleanup >"${WORK}/log-kill-readfail" 2>&1 || rc=$?
  if [ "${rc}" -ne 0 ] && [ -n "$(pending)" ] && grep -q "ошибка чтения Docker" "${WORK}/log-kill-readfail"; then
    echo "OK:   kill: отказ чтения Docker — cleanup маркер не снимает, остаток «ошибка чтения» (код ${rc})"
  else echo "FAIL: kill: cleanup при отказе чтения — код ${rc}, маркер: $(pending)"; FAILS=$((FAILS + 1)); fi
  rc=0; bash web/scripts/area-check.sh cleanup >/dev/null 2>&1 || rc=$?
  left="$(test_leftovers; markers; pending)"
  if [ "${rc}" -eq 0 ] && [ -z "${left}" ]; then echo "OK:   kill: cleanup восстановил после завершения операции"
  else echo "FAIL: kill: cleanup — код ${rc}, остатки: $(echo ${left:-нет})"; FAILS=$((FAILS + 1)); fi
else
  echo "FAIL: kill: операция не наступила"; FAILS=$((FAILS + 1)); wait "${pid}" || true
fi
bash web/scripts/area-check.sh up catalog >/dev/null

# --- L4a.4: снятие маркера только при доказанном завершении ------------------------------------------------------
no_pending() {
  local left; left="$(test_leftovers; markers; pending)"
  if [ -z "${left}" ]; then echo "OK:   $1: маркеров и остатков нет"; else echo "FAIL: $1: остатки: $(echo ${left})"; FAILS=$((FAILS + 1)); fi
}
# Обёртка операции убита до op-end (и до строки timeout:); сама операция завершается у демона позже. Процессов
# прогона и ресурсов не остаётся, но завершение не доказано — только решение оператора.
flag="${WORK}/flag-wrapkill"; rm -f "${flag}" "${flag}.done"
launch "${WORK}/log-wrapkill" SHIM_MODE=late SHIM_MATCH='^network create --internal .*-ctl$' SHIM_FLAG="${flag}" SHIM_DELAY_S=15
pid=$!
if wait_flag "${flag}" "${pid}"; then
  kill -KILL "${pid}"
  pkill -KILL -f "pending-nt-v02dev-areacheck-${pid}\.txt|nt-v02dev-areacheck-${pid}\.lock" || true
  wait "${pid}" 2>/dev/null || true
  for _ in $(seq 1 120); do pgrep -f "nt-v02dev-areacheck-${pid}[.-]" >/dev/null || break; sleep 0.5; done
  run="nt-v02dev-areacheck-${pid}"
  if grep -q "^op-start: " "web/.attest-v02dev/pending-${run}.txt" && ! grep -q "^timeout: " "web/.attest-v02dev/pending-${run}.txt"; then
    echo "OK:   wrapper-kill: в журнале op-start без op-end, строк timeout: нет"
  else echo "FAIL: wrapper-kill: журнал $(cat "web/.attest-v02dev/pending-${run}.txt" 2>&1 | tr '\n' ' ')"; FAILS=$((FAILS + 1)); fi
  expect_rc 1 "wrapper-kill: процессов и ресурсов нет, но cleanup маркер не снимает" bash web/scripts/area-check.sh cleanup
  in_log "wrapper-kill: причина — операция без доказанного завершения" "без доказанного завершения"
  in_log "wrapper-kill: указана процедура оператора" "AREA_CHECK_ACK_UNCONFIRMED=${run}"
  expect_rc 0 "wrapper-kill: решение оператора снимает маркер" env AREA_CHECK_ACK_UNCONFIRMED="${run}" bash web/scripts/area-check.sh cleanup
  no_pending "wrapper-kill"
else
  echo "FAIL: wrapper-kill: операция не наступила"; FAILS=$((FAILS + 1)); wait "${pid}" || true
fi

# Самостоятельный up (review #9 A): маркер и журнал до первой изменяющей операции; основной процесс и обёртка убиты
# во время `compose up` — завершение не доказано, cleanup маркер не снимает.
bash web/scripts/area-check.sh down catalog >/dev/null
flag="${WORK}/flag-upkill"; rm -f "${flag}" "${flag}.done"
LAUNCH_ARGS="up catalog" launch "${WORK}/log-upkill" SHIM_MODE=late SHIM_MATCH='^compose .* up --detach' \
  SHIM_FLAG="${flag}" SHIM_DELAY_S=5
pid=$!
if wait_flag "${flag}" "${pid}"; then
  kill -KILL "${pid}"
  pkill -KILL -f "pending-nt-v02dev-areacheck-${pid}\.txt|nt-v02dev-areacheck-${pid}\.lock" || true
  wait "${pid}" 2>/dev/null || true
  for _ in $(seq 1 240); do pgrep -f "compose .*nulltrace-v02dev-area-catalog.* up " >/dev/null || break; sleep 0.5; done
  run="nt-v02dev-areacheck-${pid}"; p="web/.attest-v02dev/pending-${run}.txt"
  if head -n 1 "${p}" 2>/dev/null | grep -q "незавершённая изменяющая операция" \
      && awk '/^op-start: .* docker compose/{s++} /^op-end: /{e++} END{exit !(s > e)}' "${p}"; then
    echo "OK:   up-kill: маркер с заголовком, compose up в журнале без op-end"
  else echo "FAIL: up-kill: журнал $(tr '\n' ' ' <"${p}" 2>&1)"; FAILS=$((FAILS + 1)); fi
  expect_rc 2 "up-kill: check отказывает" bash web/scripts/area-check.sh check catalog
  in_log "up-kill: причина отказа check" "${REFUSE_CHECK}"
  expect_rc 1 "up-kill: cleanup маркер не снимает" bash web/scripts/area-check.sh cleanup
  in_log "up-kill: причина — операция без доказанного завершения" "без доказанного завершения"
  expect_rc 0 "up-kill: решение оператора" env AREA_CHECK_ACK_UNCONFIRMED="${run}" bash web/scripts/area-check.sh cleanup
  no_pending "up-kill"
else
  echo "FAIL: up-kill: операция не наступила"; sed 's/^/      /' "${WORK}/log-upkill" | tail -n 5; FAILS=$((FAILS + 1))
  wait "${pid}" || true
fi
bash web/scripts/area-check.sh up catalog >/dev/null

# Поддельные и неполные маркеры (прогон с несуществующим pid).
FRUN="nt-v02dev-areacheck-999999"; FP="web/.attest-v02dev/pending-${FRUN}.txt"
EP="${DOCKER_HOST:-$(docker context inspect --format '{{.Endpoints.docker.Host}}')}"
INIT_START="$(date -d "$(ps -o lstart= -p 1)" +%s)"
fake() {  # поля сверх обязательных — аргументы; заголовок — как у begin_mutation
  printf '%s\n' "area-check: незавершённая изменяющая операция" "run: ${FRUN}" "epoch: $(date +%s)" "pid: 999999" \
    "pidstart: 1" "lock: /tmp/${FRUN}.lock" "$@" >"${FP}"
}
refused() {  # описание, ожидаемая причина
  expect_rc 1 "$1: cleanup отказывает" bash web/scripts/area-check.sh cleanup
  in_log "$1: причина" "$2"
  [ -e "${FP}" ] || { echo "FAIL: $1: маркер снят"; FAILS=$((FAILS + 1)); }
  expect_rc 0 "$1: решение оператора" env AREA_CHECK_ACK_UNCONFIRMED="${FRUN}" bash web/scripts/area-check.sh cleanup
  no_pending "$1"
}
if kill -0 999999 2>/dev/null; then echo "FAIL: pid 999999 существует — поддельные маркеры не проверены"; FAILS=$((FAILS + 1))
else
  fake; refused "fake: нет полей endpoint/daemon" "поля маркера отсутствуют или некорректны"
  fake "endpoint: ${EP}" "daemon: unknown"; sed -i 1d "${FP}"
  refused "fake: нет заголовка маркера" "(заголовок)"
  fake "endpoint: ${EP}" "daemon: unknown" "pid: 1"; sed -i '0,/^pid: 999999$/{/^pid: 999999$/d}' "${FP}"
  refused "fake: pid не из имени прогона" "поля маркера отсутствуют или некорректны"
  fake "endpoint: unix:///other.sock" "daemon: unknown"
  refused "fake: другая конечная точка Docker" "не к исходной конечной точке"
  fake "endpoint: ${EP}" "daemon: 1 ${INIT_START}" "timeout: 2 docker network create"
  refused "fake: тайм-аут, исходный демон (pid 1) работает" "без доказанного завершения"
  fake "endpoint: ${EP}" "daemon: 999998 1" "op-start: 1-1 docker network create"
  refused "fake: исходного демона нет, текущий запущен до прогона" "без доказанного завершения"
  fake "endpoint: ${EP}" "daemon: unknown"
  expect_rc 2 "fake: AREA_CHECK_RUNS не делает чужой маркер своим" env AREA_CHECK_RUNS="${FRUN}" bash web/scripts/area-check.sh check catalog
  in_log "fake: AREA_CHECK_RUNS — причина отказа" "${REFUSE_CHECK}"
  expect_rc 0 "fake: поля корректны, операций нет, та же конечная точка — cleanup снимает" bash web/scripts/area-check.sh cleanup
  no_pending "fake: доказанное завершение"
fi

# Сериализация: переменные окружения и унаследованный дескриптор 9 не обходят блокировку.
mkdir -p web/.attest-v02dev
flock -x web/.attest-v02dev/area-check.lock sleep 60 & holder=$!
sleep 0.5
for cmd in "verify catalog" "down catalog" "up catalog"; do
  expect_rc 2 "serialize: ${cmd} при занятой блокировке (AREA_CHECK_SERIAL=1)" \
    env AREA_CHECK_SERIAL=1 AREA_CHECK_SERIAL_WAIT_S=2 bash web/scripts/area-check.sh ${cmd}
  in_log "serialize: ${cmd} — «другой запуск»" "другой запуск"
done
expect_rc 2 "serialize: дескриптор 9 на тот же файл блокировки (другое открытие) не обходит" env AREA_CHECK_SERIAL_WAIT_S=2 \
  bash -c 'exec 9>>web/.attest-v02dev/area-check.lock; exec bash web/scripts/area-check.sh check catalog'
pkill -P "${holder}" 2>/dev/null || true; kill "${holder}" 2>/dev/null || true; wait "${holder}" 2>/dev/null || true
bash web/scripts/area-check.sh up catalog >/dev/null

# L4a.4-H (review #15): журнал selftest-arm доказывает завершение операций, но ресурс остался (сеть с меткой теста без
# метки прогона — on_exit её не удаляет) — маркер тестового режима не снимается, код 3, check и arm отказывают; cleanup
# удаляет остаток и снимает маркер по журналу (решение оператора не требуется).
st_markers() { find web/.attest-v02dev -maxdepth 1 -name 'selftest-*.txt' 2>/dev/null || true; }
expect_rc 3 "L4a.4-H: selftest-arm с неудалённым ресурсом — очистка не подтверждена" \
  env AREA_CHECK_FAULT=selftest-leftover bash web/scripts/area-check.sh selftest-arm
in_log "L4a.4-H: причина — очистка тестового режима не подтверждена" "очистка тестового режима не подтверждена"
if [ -n "$(st_markers)" ] && [ -n "$(markers)" ] && [ -n "$(docker network ls -q --filter "label=${TEST_LABEL}")" ]; then
  echo "OK:   L4a.4-H: маркер selftest-*, диагностика и остаток сохранены"
else echo "FAIL: L4a.4-H: маркер «$(st_markers)», диагностика «$(markers)»"; FAILS=$((FAILS + 1)); fi
expect_rc 2 "L4a.4-H: check при маркере selftest-arm" bash web/scripts/area-check.sh check catalog
in_log "L4a.4-H: check — причина отказа" "${REFUSE_CHECK}"
expect_rc 0 "L4a.4-H: cleanup — остаток удалён, журнал доказывает завершение" bash web/scripts/area-check.sh cleanup
if [ -z "$(st_markers)" ]; then no_pending "L4a.4-H: после cleanup"
else echo "FAIL: L4a.4-H: маркер selftest-* не снят"; FAILS=$((FAILS + 1)); fi
bash web/scripts/area-check.sh up catalog >/dev/null

bash web/scripts/area-check.sh down catalog
if [ "${FAILS}" -ne 0 ]; then echo "REGRESSION L4a: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "REGRESSION L4a: ПРОЙДЕН"
