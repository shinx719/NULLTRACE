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
# (сетевые проверки пройдены, но подтверждение не публикуется). Проверяются только ресурсы с меткой теста и процессы «канарейки»;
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
launch() {  # журнал, переменные окружения... — check catalog в отдельной группе процессов (как selftest-interrupt)
  local log="$1"; shift
  env SHIM_REAL="${REAL_DOCKER}" PATH="${WORK}/bin:${PATH}" "$@" \
    setsid python3 -c 'import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.execvp("bash", ["bash", *sys.argv[1:]])' \
    "${AREA_CHECK}" check catalog >"${log}" 2>&1 &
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

bash web/scripts/area-check.sh down catalog
if [ "${FAILS}" -ne 0 ]; then echo "REGRESSION L4a: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "REGRESSION L4a: ПРОЙДЕН"
