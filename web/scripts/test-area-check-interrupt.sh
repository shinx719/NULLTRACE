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
# Случаи (каждый для INT и TERM): клиент одноразового зонда убит между create и start (точная причина L4a,
# установлена по журналу событий Docker); отложенное создание контрольной сети и «приманки». Проверяются только ресурсы с меткой теста и процессы «канарейки»;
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

mkdir -p "${WORK}/bin"
ln -s "${SHIM}" "${WORK}/bin/docker"
bash web/scripts/area-check.sh cleanup >/dev/null
bash web/scripts/area-check.sh up catalog >/dev/null

run_case() {  # имя, сигнал, режим подмены (split|late), регулярное выражение операции
  local what="$1" sig="$2" mode="$3" match="$4" pid rc left flag="${WORK}/flag-$1-$2"
  rm -f "${flag}" "${flag}.done"
  SHIM_REAL="${REAL_DOCKER}" SHIM_MODE="${mode}" SHIM_MATCH="${match}" SHIM_FLAG="${flag}" SHIM_DELAY_S="${DELAY}" \
    PATH="${WORK}/bin:${PATH}" \
    setsid python3 -c 'import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.execvp("bash", ["bash", *sys.argv[1:]])' \
    "${AREA_CHECK}" check catalog >"${WORK}/log-${what}-${sig}" 2>&1 &
  pid=$!
  for _ in $(seq 1 600); do [ -e "${flag}" ] && break; kill -0 "${pid}" 2>/dev/null || break; sleep 0.1; done
  if [ ! -e "${flag}" ]; then
    echo "FAIL: ${what} ${sig}: операция не наступила"; sed 's/^/      /' "${WORK}/log-${what}-${sig}"
    FAILS=$((FAILS + 1)); wait "${pid}" || true; return
  fi
  kill -s "${sig}" -- "-${pid}" 2>/dev/null || true
  rc=0; wait "${pid}" || rc=$?
  sleep $((DELAY + 3))  # отложенная операция заведомо завершилась
  left="$(test_leftovers)"
  if [ -z "${left}" ] && [ "${rc}" -ne 0 ]; then
    echo "OK:   ${what}: прерывание ${sig} (код ${rc}) — временных ресурсов не осталось"
  else
    echo "FAIL: ${what}: прерывание ${sig} (код ${rc}), остатки: $(echo ${left:-нет})"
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
bash web/scripts/area-check.sh down catalog
if [ "${FAILS}" -ne 0 ]; then echo "REGRESSION L4a: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "REGRESSION L4a: ПРОЙДЕН"
