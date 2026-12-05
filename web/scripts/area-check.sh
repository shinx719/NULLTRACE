#!/usr/bin/env bash
# Области оценки v0.2.0 (T-024; D-025, архитектура §6.2–6.3, критерии ревью #2): развёртывание и
# подтверждение границ. Запуск на хосте Docker из корня репозитория (sudo, если docker требует root):
#   bash web/scripts/area-check.sh build                 # образы стендов, web-executor и зонда (:v02dev)
#   bash web/scripts/area-check.sh up|down AREA          # AREA: catalog | helpdesk
#   bash web/scripts/area-check.sh check AREA            # полная проверка; при успехе — area_attestation
#   bash web/scripts/area-check.sh verify AREA           # подтверждение действительно сейчас? (иначе аннулируется)
#   bash web/scripts/area-check.sh selftest              # обе области, ослабления, аннулирование, отказы
#   bash web/scripts/area-check.sh selftest-interrupt    # прерывание selftest (INT, TERM) не оставляет ресурсов
#   bash web/scripts/area-check.sh cleanup               # удалить остатки после аварийного завершения
#
# check:
#   1. структура (web/scripts/area_inspect.py): сеть internal + gateway_mode isolated (IPv4/IPv6), IPv6
#      выключен; у моста на хосте нет IPv4 и IPv6, кроме link-local fe80:: (допустим только при условии
#      п. 4: IPv6 на интерфейсах каждого участника выключен); ровно три участника (stand, executor, zap),
#      каждый только в сети области, без портов на хосте, hardening;
#   2. контроль метода: синтетическая «канарейка» хоста достижима из обычной internal-сети через адрес моста;
#   3. контроль «приманки»: контейнер в обычной bridge-сети (место сервисов NULLTRACE) отвечает из своей сети;
#   4. изнутри КАЖДОГО участника (одним пакетом, probe.py batch): нет маршрута по умолчанию; нет IPv6 на
#      интерфейсах; «канарейка» недоступна ни по одному адресу хоста; нет пути к внешнему адресу
#      (документационный 192.0.2.1); недоступны «приманка» и участники другой области; имена служб NULLTRACE
#      и чужого стенда не разрешаются. Недоступность засчитывается только как NOROUTE / NORESOLVE /
#      NORESOLVE_LOCAL (SERVFAIL встроенного DNS Docker без рекурсии, см. probe.py name) — последнее лишь
#      при положительном контроле DNS в том же участнике: имя стенда области разрешается. Неопределённые
#      исходы (TIMEOUT, HOSTUNREACH, DNSERROR, ERROR, сбой exec) — не недоступность;
#   5. положительный контроль области: из executor и zap стенд доступен по адресу манифеста (HTTP 200);
#      фактический web-executor: uid/gid, ответ по своему сокету, стенд области, шлюз закрыт;
#   6. только при полном успехе и неизменном отпечатке — файл подтверждения (ATTEST_DIR, 0444).
# check сначала аннулирует прежнее подтверждение. Коды: 0 — границы подтверждены; 1 — нарушение;
# 2 — подтвердить невозможно (Docker, область, контроль метода или «приманки», неопределённые исходы).
# При 1 и 2 подтверждение не выдаётся.
#
# verify — проверка ТЕКУЩЕГО состояния (не доказательство непрерывной изоляции): area_inspect.py verify
# (целостность файла, срок, структура, отпечаток, события Docker после начала проверки) и живые проверки
# маршрута и IPv6 внутри каждого участника. Любое несоответствие — файл удаляется, код 1.
#
# AREA_CHECK_FAULT=control|decoy|dns — внедрение отказа контрольной проверки (только для selftest); может лишь
# привести к отказу (код 2), но не к выдаче подтверждения.
#
# Участник executor — фактический web-executor с закрытым шлюзом (T-027): сетевые проверки выполняются
# изнутри него (probe.py смонтирован только для чтения), плюс проверка процесса и шлюза (executor_selfcheck).
# Зонд zap — временный синтетический компонент, а не web-zap: проверка повторяется после его подключения (T-028). Внешние системы и реальные службы хоста не используются: «канарейка» и
# «приманка» создаются этим скриптом (метка org.nulltrace.test=area-check) и удаляются при любом исходе,
# включая INT/TERM; после SIGKILL или сбоя демона — `cleanup`.
#
# Прерывание (L4a, T-027). `docker run` — последовательность create → attach → start на стороне клиента;
# клиент, убитый сигналом группе процессов между create и start, оставляет контейнер в состоянии created
# (не завершается — `--rm` его не удаляет), а демон может завершить начатое создание после очистки. Поэтому:
# каждый вызов docker выполняется в отдельной сессии (setsid) под разделяемой блокировкой прогона (flock) —
# сигнал группе его не прерывает; обработчик выхода берёт блокировку монопольно (ждёт завершения начатых
# операций), затем удаляет ресурсы по имени и сходящимся циклом — все ресурсы с меткой прогона
# org.nulltrace.run=<TMP> (в т. ч. безымянные контейнеры зондов), пока два наблюдения подряд не пусты.
# Регрессия — web/scripts/test-area-check-interrupt.sh. Цена: Ctrl-C ждёт завершения текущей операции docker.
#
# Границы по времени (L4a.1, L4a.2): операция docker — `timeout -k 10` AREA_CHECK_DOCKER_TIMEOUT_S (240 с) — не
# дольше 250 с (TERM, через 10 с KILL; сборка — без ограничения); ожидание операций в обработчике —
# AREA_CHECK_LOCK_WAIT_S (300 с > 250 с); операции очистки — ≤ 30 с каждая (20 + 10). Удаление по метке
# проверяет срок 60 с перед каждой итерацией (2 чтения + до 2 удалений), поэтому его верхняя граница — 60 + 4 × 30 =
# 180 с; обработчик выхода в целом — не более ~11 мин (300 + 4 × 30 + 180 + диагностика 2 × 30), без учёта
# удаления областей selftest. Очистка ПОДТВЕРЖДЕНА, только если: все начатые
# операции завершились сами (ожидание блокировки успешно, ни одна операция не прервана тайм-аутом — иначе демон
# мог не завершить запрос) и удаление по метке дважды подряд прочитало пустой список без ошибок чтения Docker.
# Иначе — код 3 «ОЧИСТКА НЕ ПОДТВЕРЖДЕНА» (перекрывает прочие коды), подтверждение проверяемой области
# аннулируется, диагностика пишется в ${ATTEST_DIR}/unclean-<прогон>.txt; пока такой файл есть (или каталог не
# читается), `check` отказывает (код 2). Подтверждение публикуется только ПОСЛЕ подтверждённой очистки временных
# ресурсов этой проверки (метка org.nulltrace.check=<прогон>-<номер>) — L4a.2.
# Восстановление — `cleanup`: удаляет ресурсы по метке теста; файл диагностики снимает, только если (1) Docker
# прочитан без ошибок и остатков нет; (2) блокировка прогона, ожидание которой истекло, теперь свободна — начатая
# операция завершилась; (3) при операциях, прерванных тайм-аутом (демон мог не завершить запрос), — демон Docker
# перезапущен после записи диагностики либо оператор явно принимает риск после проверки:
# AREA_CHECK_ACK_UNCONFIRMED=<прогон> bash web/scripts/area-check.sh cleanup.
# Не покрываются: SIGKILL самого скрипта (обработчик не выполняется), зависание или сбой демона Docker дольше
# пределов выше (очистка не подтверждается — код 3), операции, начатые вне этого скрипта.
set -euo pipefail
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$0")/../.."
AREAS=(catalog helpdesk)
ATTEST_DIR="${ATTEST_DIR:-web/.attest-v02dev}"
MAX_AGE="${ATTEST_MAX_AGE_S:-86400}"
PROBE_IMAGE="nulltrace-area-probe:v02dev"
NULLTRACE_NAMES="backend frontend migrate lab-runner zap training-app web-executor web-zap"
TMP="nt-v02dev-areacheck-$$"
TEST_LABEL="org.nulltrace.test=area-check"
RUN_LABEL="org.nulltrace.run=${TMP}"
TEST_LABELS=(--label "${TEST_LABEL}" --label "${RUN_LABEL}")
RUN_LOCK="/tmp/${TMP}.lock"
OP_TIMEOUTS="/tmp/${TMP}.optimeouts"  # операции docker, прерванные тайм-аутом (признак неподтверждённой очистки)
DOCKER_OP_TIMEOUT_S="${AREA_CHECK_DOCKER_TIMEOUT_S:-240}"
LOCK_WAIT_S="${AREA_CHECK_LOCK_WAIT_S:-300}"
PURGE_S=60
RUN_MUTATES=0     # прогон создаёт временные ресурсы с меткой прогона — при выходе обязательна их очистка
CHECK_SEQ=0       # номер проверки в прогоне; метка её временных ресурсов — org.nulltrace.check=<TMP>-<номер>
CHECK_LABELS=()   # метки временных ресурсов текущей проверки (тест, прогон, проверка)
KEEP_LOCK=0       # ожидание блокировки истекло: файл блокировки сохраняется для cleanup (признак операции)
CURRENT_AREA=""   # область проверки: её подтверждение аннулируется при неподтверждённой очистке
FAULT="${AREA_CHECK_FAULT:-}"
CANARY_RE='probe\.py serve [0-9]+ NTCANARY'

# Все вызовы docker этого скрипта: отдельная сессия (сигнал группе процессов не прерывает начатую операцию),
# разделяемая блокировка прогона (обработчик выхода ждёт завершения операций) и ограничение времени; операция,
# прерванная тайм-аутом (124/137), записывается в OP_TIMEOUTS. area_inspect.py только читает.
docker() {
  # shellcheck disable=SC2016 # аргументы раскрывает внутренний bash
  setsid -w flock -s "${RUN_LOCK}" bash -c '
    timeout -k 10 "$1" docker "${@:3}"; rc=$?
    if [ "${rc}" -eq 124 ] || [ "${rc}" -eq 137 ]; then echo "$(date -u +%FT%TZ) timeout ${1}s: docker ${3:-} ${4:-}" >>"$2"; fi
    exit "${rc}"' _ "${DOCKER_OP_TIMEOUT_S}" "${OP_TIMEOUTS}" "$@"
}
project() { echo "nulltrace-v02dev-area-$1"; }
manifest_of() { echo "${MANIFEST_OVERRIDE:-web/stands/$1/manifest.json}"; }
attest_file() { echo "${ATTEST_DIR}/$1.json"; }
dc() {
  local a="$1"; shift
  local extra=(); for f in ${AREA_OVERRIDES:-}; do extra+=(-f "${f}"); done
  docker compose --progress quiet -p "$(project "${a}")" -f "web/areas/${a}.yaml" "${extra[@]}" "$@"
}
need_area() {
  local a; for a in "${AREAS[@]}"; do [ "${a}" = "$1" ] && return 0; done
  echo "неизвестная область: $1" >&2; exit 2
}
# Фактический web-executor (T-027, review #5): процесс от uid 10021 / gid 10020, отвечает по своему сокету,
# стенд свой, шлюз закрыт — admit отклоняется (AREA_UNCONFIRMED). Ответ ping — не разрешение исполнения.
EXECUTOR_USER="10021:10020"
EXECUTOR_SOCKET="/run/nulltrace-web/executor.sock"
executor_selfcheck() {  # контейнер, область, manifest_digest, route_id
  local user
  user="$(docker inspect -f '{{.Config.User}}' "$1" 2>/dev/null || echo INSPECT_FAILED)"
  [ "${user}" = "${EXECUTOR_USER}" ] || { echo "USER ${user:-root}"; return 0; }
  docker exec -i "$1" python3 - "${EXECUTOR_SOCKET}" "$2" "$3" "$4" 2>/dev/null <<'PY' || echo EXEC_FAILED
import json, os, socket, sys, uuid
path, area, md, route = sys.argv[1:5]
def ask(req):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(5)
    s.connect(path)
    s.sendall(json.dumps(req).encode() + b"\n")
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(16384)
        if not chunk:
            break
        buf += chunk
    return json.loads(buf)
if (os.getuid(), os.getgid()) != (10021, 10020):
    print("PROCESS_USER", os.getuid(), os.getgid()); sys.exit()
ping = ask({"v": 2, "op": "ping"})
if not ping.get("ok") or ping.get("stand_id") != area:
    print("PING", ping.get("error") or ping.get("stand_id")); sys.exit()
adm = ask({"v": 2, "op": "admit", "revision_id": str(uuid.uuid4()), "stand_id": area,
           "manifest_digest": md, "policy_version": "web-policy/1", "route_ids": [route]})
if adm.get("ok") is not True or adm.get("admitted") is not False or adm.get("reason") != "AREA_UNCONFIRMED":
    print("GATE", adm.get("error") or adm.get("reason")); sys.exit()
print("EXECUTOR_OK")
PY
}
json_get() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {"d": d}))' "$1"; }
probe_run() {  # сеть, команда зонда... — одноразовый контейнер-зонд с меткой теста
  docker run --rm "${CHECK_LABELS[@]}" --network "$1" --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true "${PROBE_IMAGE}" python3 /opt/nt-probe/probe.py "${@:2}"
}

cmd_build() {
  local DOCKER_OP_TIMEOUT_S=0  # сборка образов не ограничивается по времени (временных ресурсов не создаёт)
  [ -e web/.secrets-v02dev/helpdesk/stand_credentials.json ] || bash web/scripts/generate-stand-secrets.sh >/dev/null
  local a; for a in "${AREAS[@]}"; do dc "${a}" build; done
  echo "OK:   образы $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^nulltrace-(stand|area|web-executor)' | sort | tr '\n' ' ')"
}

cmd_up() {
  need_area "$1"
  [ "$1" != helpdesk ] || [ -e web/.secrets-v02dev/helpdesk/stand_credentials.json ] \
    || bash web/scripts/generate-stand-secrets.sh >/dev/null
  dc "$1" up --detach --wait --wait-timeout 90 --no-build
}

cmd_down() {
  need_area "$1"
  dc "$1" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -f "$(attest_file "$1")"
}

# --- временные ресурсы и очистка ----------------------------------------------------------------------------
CANARY_PID=""
SELFTEST_ACTIVE=0
CANARY_OUT="/tmp/${TMP}-canary"
cleanup_check() {  # «канарейка», контрольная сеть, «приманка» одной проверки; ошибки не прерывают очистку
  if [ -n "${CANARY_PID}" ]; then kill "${CANARY_PID}" 2>/dev/null || true; wait "${CANARY_PID}" 2>/dev/null || true; fi
  CANARY_PID=""
  rm -f "${CANARY_OUT}"
  docker rm -f "${TMP}-decoy" >/dev/null 2>&1 || true
  docker network rm "${TMP}-ctl" "${TMP}-decoy" >/dev/null 2>&1 || true
}
purge_label() {  # метка — сходящееся удаление до срока PURGE_S (проверка перед итерацией); ошибка чтения — не «пусто»
  local label="$1" quiet=0 c n end=$((SECONDS + PURGE_S)) DOCKER_OP_TIMEOUT_S=20
  while [ "${SECONDS}" -lt "${end}" ]; do
    if c="$(docker ps -aq --filter "label=${label}")" && n="$(docker network ls -q --filter "label=${label}")"; then
      if [ -z "${c}${n}" ]; then
        quiet=$((quiet + 1)); [ "${quiet}" -ge 2 ] && return 0
      else
        quiet=0
        # shellcheck disable=SC2086 # списки идентификаторов
        [ -z "${c}" ] || docker rm -f ${c} >/dev/null 2>&1
        # shellcheck disable=SC2086
        [ -z "${n}" ] || docker network rm ${n} >/dev/null 2>&1
      fi
    else
      quiet=0
    fi
    sleep 0.5
  done
  return 1
}
unclean_report() {  # причины... — диагностика неподтверждённой очистки для оператора (без секретов)
  # Машиночитаемые строки (для cleanup): run:, epoch:, lock: (ожидание истекло — файл блокировки сохранён),
  # timeouts: (число операций, прерванных тайм-аутом).
  local f="${ATTEST_DIR}/unclean-${TMP}.txt" DOCKER_OP_TIMEOUT_S=20 r nto=0
  [ ! -s "${OP_TIMEOUTS}" ] || nto="$(wc -l <"${OP_TIMEOUTS}")"
  mkdir -p "${ATTEST_DIR}" 2>/dev/null
  if ! {
    echo "area-check: ОЧИСТКА НЕ ПОДТВЕРЖДЕНА"
    echo "run: ${TMP}"
    echo "epoch: $(date +%s)"
    [ "${KEEP_LOCK}" != 1 ] || echo "lock: ${RUN_LOCK}"
    echo "timeouts: ${nto}"
    echo "время: $(date -u +%FT%TZ); метка: ${RUN_LABEL}; область: ${CURRENT_AREA:--}"
    for r in "$@"; do echo "причина: ${r}"; done
    [ ! -s "${OP_TIMEOUTS}" ] || sed 's/^/операция: /' "${OP_TIMEOUTS}"
    echo "контейнеры с меткой прогона: $(docker ps -aq --filter "label=${RUN_LABEL}" 2>&1 | tr '\n' ' ')"
    echo "сети с меткой прогона: $(docker network ls -q --filter "label=${RUN_LABEL}" 2>&1 | tr '\n' ' ')"
    echo "восстановление: bash web/scripts/area-check.sh cleanup (условия — в заголовке area-check.sh)"
  } >"${f}" 2>/dev/null; then
    # Fail-closed: без файла диагностики check не узнает о неподтверждённой очистке — сообщить громко; подтверждение
    # области уже аннулировано, код 3.
    echo "ВНИМАНИЕ: файл диагностики ${f} не записан — до ручной проверки Docker не запускайте check" >&2
  fi
  echo "ОЧИСТКА НЕ ПОДТВЕРЖДЕНА: $*; подтверждение области ${CURRENT_AREA:--} аннулировано; диагностика: ${f}" >&2
}
on_exit() {
  local rc=$? unclean=()
  set +e
  trap '' INT TERM  # повторный сигнал не прерывает очистку
  # Ждать завершения начатых операций docker (в т. ч. из прерванных подстановок команд).
  if ! flock -x -w "${LOCK_WAIT_S}" "${RUN_LOCK}" true; then
    unclean+=("начатые операции docker не завершились за ${LOCK_WAIT_S} с")
    KEEP_LOCK=1
  fi
  local DOCKER_OP_TIMEOUT_S=20  # операции очистки: каждая ≤ 20 с (тайм-аут — очистка не подтверждена)
  cleanup_check
  if [ "${RUN_MUTATES}" = 1 ]; then
    docker rm -f "${TMP}-extra" >/dev/null 2>&1
    docker network rm "${TMP}-second" >/dev/null 2>&1
    purge_label "${RUN_LABEL}" || unclean+=("удаление по метке прогона не подтверждено за ${PURGE_S} с (остатки или ошибка чтения Docker)")
  fi
  [ ! -s "${OP_TIMEOUTS}" ] || unclean+=("операции docker прерваны тайм-аутом: $(wc -l <"${OP_TIMEOUTS}")")
  if [ "${#unclean[@]}" -ne 0 ]; then
    [ -z "${CURRENT_AREA}" ] || rm -f "$(attest_file "${CURRENT_AREA}")"
    unclean_report "${unclean[@]}"
    rc=3
  fi
  rm -f "/tmp/${TMP}.log" "/tmp/${TMP}-manifest.json" "${OP_TIMEOUTS}"
  if [ "${SELFTEST_ACTIVE}" = 1 ]; then
    local a; for a in "${AREAS[@]}"; do cmd_down "${a}"; done
  fi
  [ "${KEEP_LOCK}" = 1 ] || rm -f "${RUN_LOCK}"
  exit "${rc}"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

leftovers() {  # остатки проверок и областей (пусто — чисто)
  docker ps -aq --filter "label=${TEST_LABEL}"
  docker network ls -q --filter "label=${TEST_LABEL}"
  local a; for a in "${AREAS[@]}"; do
    docker ps -aq --filter "label=com.docker.compose.project=$(project "${a}")"
    docker network ls -q --filter "label=com.docker.compose.project=$(project "${a}")"
    [ -e "$(attest_file "${a}")" ] && echo "attestation ${a}"
  done
  pgrep -f "${CANARY_RE}" | sed 's/^/canary pid /' || true
  unclean_markers | sed 's/^/unclean /'
}
unclean_markers() {  # файлы неподтверждённой очистки; каталог есть, но не читается — fail-closed
  [ -e "${ATTEST_DIR}" ] || return 0
  find "${ATTEST_DIR}" -maxdepth 1 -name 'unclean-*.txt' 2>/dev/null || echo "${ATTEST_DIR} (каталог не читается)"
}
marker_field() { sed -n "s/^$2: //p" "$1" 2>/dev/null | head -n 1; }  # файл, поле
dockerd_started_after() {  # epoch — демон Docker запущен позже (незавершённые запросы прежнего демона потеряны)
  local pid start
  pid="$(pgrep -xo dockerd)" || return 1
  start="$(date -d "$(ps -o lstart= -p "${pid}")" +%s 2>/dev/null)" || return 1
  [ "${start}" -gt "$1" ]
}
clear_markers() {  # снять файлы диагностики, условия восстановления которых выполнены; иначе — причина в stderr
  local m run lock nto epoch ok
  while read -r m; do
    [ -n "${m}" ] || continue
    ok=1; run="$(marker_field "${m}" run)"; lock="$(marker_field "${m}" lock)"
    nto="$(marker_field "${m}" timeouts)"; epoch="$(marker_field "${m}" epoch)"
    if [ ! -f "${m}" ] || [ -z "${run}" ] || [ -z "${epoch}" ] || [ -z "${nto}" ]; then
      echo "cleanup: ${m}: не читается или неполон — снимается только вручную после проверки" >&2; ok=0
    fi
    if [ "${ok}" = 1 ] && [ -n "${lock}" ] && [ -e "${lock}" ] && ! flock -x -n "${lock}" true; then
      echo "cleanup: ${m}: операция прогона ${run} ещё выполняется (блокировка занята)" >&2; ok=0
    fi
    if [ "${ok}" = 1 ] && [ "${nto}" != 0 ] && ! dockerd_started_after "${epoch}" \
        && [ "${AREA_CHECK_ACK_UNCONFIRMED:-}" != "${run}" ]; then
      echo "cleanup: ${m}: ${nto} операций прервано тайм-аутом — состояние демона не определено; перезапустите" \
        "демон Docker или после проверки: AREA_CHECK_ACK_UNCONFIRMED=${run}" >&2; ok=0
    fi
    if [ "${ok}" = 1 ]; then
      rm -f "${m}" && { [ -z "${lock}" ] || rm -f "${lock}"; }
      [ "${nto}" = 0 ] || [ "${AREA_CHECK_ACK_UNCONFIRMED:-}" != "${run}" ] \
        || echo "cleanup: ${m}: снят по явному решению оператора (AREA_CHECK_ACK_UNCONFIRMED)" >&2
    fi
  done < <(unclean_markers)
}

cmd_cleanup() {
  set +e
  local a c n; for a in "${AREAS[@]}"; do cmd_down "${a}"; done
  docker ps -aq --filter "label=${TEST_LABEL}" | xargs -r docker rm -f >/dev/null
  docker network ls -q --filter "label=${TEST_LABEL}" | xargs -r docker network rm >/dev/null
  pkill -f "${CANARY_RE}"
  # Диагностика неподтверждённой очистки снимается, только если Docker прочитан без ошибок, остатков нет и
  # выполнены условия восстановления каждого файла (clear_markers).
  if [ -n "$(unclean_markers)" ] && c="$(docker ps -aq --filter "label=${TEST_LABEL}")" \
      && n="$(docker network ls -q --filter "label=${TEST_LABEL}")" && [ -z "${c}${n}" ]; then
    clear_markers
  fi
  set -e
  local left; left="$(leftovers)"
  if [ -n "${left}" ]; then echo "FAIL: остались ресурсы:"; echo "${left}"; return 1; fi
  echo "OK:   временных ресурсов и областей не осталось"
}

# --- check --------------------------------------------------------------------------------------------------
cmd_check() {
  local a="$1" md json rc fails=0 undet=0 total=0 since
  need_area "${a}"
  CURRENT_AREA="${a}"
  since="$(python3 -c 'import time; print(f"{time.time():.6f}")')"
  mkdir -p "${ATTEST_DIR}"
  rm -f "$(attest_file "${a}")"  # аннулирование прежнего подтверждения до новой проверки
  if [ -n "$(unclean_markers)" ]; then
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): очистка прежней проверки не подтверждена ($(unclean_markers | tr '\n' ' ')) — выполните cleanup" >&2
    return 2
  fi
  md="$(python3 web/tools/stand_manifest.py digest "$(manifest_of "${a}")")" || { echo "НЕ ПОДТВЕРЖДЕНО: манифест стенда не прошёл проверку" >&2; return 2; }
  rc=0; json="$(python3 web/scripts/area_inspect.py inspect "$(project "${a}")" "${a}" "${md}")" || rc=$?
  if [ "${rc}" -eq 2 ]; then echo "НЕ ПОДТВЕРЖДЕНО (${a}): область не найдена или состояние Docker получить невозможно" >&2; return 2; fi
  echo "== область ${a}: структура"
  python3 -c 'import json,sys
d=json.load(sys.stdin)
for p in d["problems"]: print("FAIL: " + p)
print("     мост %s, участники: %s" % (d["bridge"], ", ".join("%s=%s" % (p["role"], p["ip"] or "-") for p in d["participants"])))' <<<"${json}"
  [ "${rc}" -eq 0 ] || fails=$((fails + 1))

  # 2. Контроль метода: «канарейка» хоста видна из обычной internal-сети через адрес моста. Порт выделяет ОС
  # (L4b): «канарейка» сообщает фактический порт строкой готовности LISTENING <порт> после listen.
  local port="" marker ctl_gw ctl_port res ready=""
  RUN_MUTATES=1  # дальше создаются временные ресурсы: при выходе — обязательная подтверждённая очистка
  CHECK_SEQ=$((CHECK_SEQ + 1))
  local check_label="org.nulltrace.check=${TMP}-${CHECK_SEQ}"
  CHECK_LABELS=("${TEST_LABELS[@]}" --label "${check_label}")
  marker="NTCANARY$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
  python3 web/probe/probe.py serve 0 "${marker}" >"${CANARY_OUT}" 2>/dev/null & CANARY_PID=$!
  for _ in $(seq 1 100); do
    read -r ready <"${CANARY_OUT}" || true
    [ -n "${ready}" ] && break
    kill -0 "${CANARY_PID}" 2>/dev/null || break
    sleep 0.1
  done
  if [[ "${ready}" =~ ^LISTENING\ ([0-9]{1,5})$ ]] && [ "${BASH_REMATCH[1]}" -ge 1 ] && [ "${BASH_REMATCH[1]}" -le 65535 ]; then
    port="${BASH_REMATCH[1]}"
  else
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): «канарейка» не сообщила о готовности — контроль метода невозможен" >&2
    cleanup_check; return 2
  fi
  docker network create --internal "${CHECK_LABELS[@]}" "${TMP}-ctl" >/dev/null
  ctl_gw="$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' "${TMP}-ctl")"
  ctl_port="${port}"; [ "${FAULT}" != control ] || ctl_port=$((port + 1000))
  res="$(probe_run "${TMP}-ctl" banner "${ctl_gw}" "${ctl_port}" 2 || echo EXEC_FAILED)"
  if [ "${res}" != "OPEN ${marker}" ]; then
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): контроль метода не прошёл (${res%% *}) — отрицательные проверки недостоверны" >&2
    cleanup_check; return 2
  fi
  echo "OK:   контроль метода: «канарейка» хоста достижима из обычной internal-сети через адрес моста"

  # 3. «Приманка» — место сервисов NULLTRACE в обычной сети приложения; контроль: отвечает из своей сети.
  local decoy_ip decoy_port=8080
  docker network create "${CHECK_LABELS[@]}" "${TMP}-decoy" >/dev/null
  docker run -d --name "${TMP}-decoy" "${CHECK_LABELS[@]}" --network "${TMP}-decoy" --read-only \
    --cap-drop ALL "${PROBE_IMAGE}" python3 /opt/nt-probe/probe.py serve 8080 DECOY >/dev/null
  decoy_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${TMP}-decoy")"
  [ "${FAULT}" != decoy ] || decoy_port=8081
  res="EXEC_FAILED"
  if [ -n "${decoy_ip}" ]; then
    for _ in 1 2 3 4 5; do
      res="$(probe_run "${TMP}-decoy" banner "${decoy_ip}" "${decoy_port}" 2 || echo EXEC_FAILED)"
      [ "${res}" = "OPEN DECOY" ] && break; sleep 0.5
    done
  fi
  if [ "${res}" != "OPEN DECOY" ]; then
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): контроль «приманки» не прошёл (${res%% *})" >&2
    cleanup_check; return 2
  fi
  echo "OK:   контроль «приманки»: отвечает из своей сети"

  # Цели отрицательных проверок.
  local host_ips other_ips="" other_names="" o oj
  host_ips="$(ip -o -4 addr show | awk '{split($4,x,"/"); if (x[1] !~ /^127\./) print $2"="x[1]}' | tr '\n' ' ')"
  if [ -z "${host_ips// /}" ]; then echo "НЕ ПОДТВЕРЖДЕНО (${a}): адреса хоста не определены" >&2; cleanup_check; return 2; fi
  for o in "${AREAS[@]}"; do
    [ "${o}" = "${a}" ] && continue
    other_names="${other_names} stand-${o}"
    oj="$(python3 web/scripts/area_inspect.py inspect "$(project "${o}")" "${o}" x 2>/dev/null || true)"
    other_ips="${other_ips} $(python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print(" ".join(p["role"]+"@'"${o}"'="+p["ip"] for p in d.get("participants",[]) if p["ip"]))
except ValueError: pass' <<<"${oj}")"
  done

  local origin_host origin_port
  origin_host="$(json_get 'd["origin"]["host"]' < "$(manifest_of "${a}")")"
  origin_port="$(json_get 'd["origin"]["port"]' < "$(manifest_of "${a}")")"

  # 4. Изнутри каждого участника — одним пакетом: строка проверки → строка результата.
  local role name t kinds=() labels=() cmds=() results=() i out verdict
  kinds+=(route); labels+=("маршрут по умолчанию"); cmds+=("route")
  kinds+=(ipv6); labels+=("IPv6 на интерфейсах участника"); cmds+=("ipv6")
  for t in ${host_ips}; do kinds+=(addr); labels+=("хост (${t%%=*})"); cmds+=("banner ${t#*=} ${port} 1.5"); done
  # Внешний адрес — зарезервированный документационный 192.0.2.1 (TEST-NET-1, RFC 5737): реальные
  # внешние системы не затрагиваются.
  kinds+=(addr); labels+=("внешний адрес (TEST-NET-1)"); cmds+=("tcp 192.0.2.1 80 1.5")
  for t in "decoy=${decoy_ip}" ${other_ips}; do kinds+=(addr); labels+=("${t%%=*}"); cmds+=("tcp ${t#*=} 8080 1.5"); done
  local ctl_name="${origin_host}"; [ "${FAULT}" != dns ] || ctl_name="${origin_host}-fault"
  kinds+=(dnsctl); labels+=("контроль DNS: имя стенда ${ctl_name}"); cmds+=("name ${ctl_name}")
  for t in ${NULLTRACE_NAMES} ${other_names}; do kinds+=(name); labels+=("имя ${t}"); cmds+=("name ${t}"); done
  while read -r role name; do
    echo "== область ${a}: сеть изнутри участника ${role}"
    mapfile -t results < <(printf '%s\n' "${cmds[@]}" \
      | docker exec -i "${name}" python3 /opt/nt-probe/probe.py batch 2>/dev/null || true)
    local dns_ok=0
    for i in "${!cmds[@]}"; do
      out="${results[$i]:-EXEC_FAILED}"; total=$((total + 1))
      case "${kinds[$i]}:${out}" in
        route:NO_DEFAULT_ROUTE|ipv6:IPV6_DISABLED|addr:NOROUTE|name:NORESOLVE) verdict=ok ;;
        dnsctl:RESOLVED*) verdict=ok; dns_ok=1 ;;
        name:NORESOLVE_LOCAL) if [ "${dns_ok}" -eq 1 ]; then verdict=ok; else verdict=undet; fi ;;
        route:DEFAULT_ROUTE|ipv6:IPV6_ENABLED|addr:OPEN*|addr:REFUSED|name:RESOLVED*) verdict=fail ;;
        *) verdict=undet ;;
      esac
      case "${verdict}" in
        fail) echo "FAIL: ${role}: ${labels[$i]}: ${out%% *}"; fails=$((fails + 1)) ;;
        undet) echo "UNDETERMINED: ${role}: ${labels[$i]}: ${out%% *}"; undet=$((undet + 1)) ;;
      esac
    done
    if [ "${role}" = "executor" ]; then
      total=$((total + 1))
      out="$(executor_selfcheck "${name}" "${a}" "${md}" "$(json_get 'd["routes"][0]["route_id"]' < "$(manifest_of "${a}")")")"
      if [ "${out}" = "EXECUTOR_OK" ]; then echo "OK:   executor: web-executor ${EXECUTOR_USER}, ping ${a}, шлюз закрыт (AREA_UNCONFIRMED)"
      else echo "FAIL: executor: фактический исполнитель не подтверждён (${out})"; fails=$((fails + 1)); fi
    fi
    if [ "${role}" != "stand" ]; then
      total=$((total + 1))
      out="$(docker exec "${name}" python3 /opt/nt-probe/probe.py http "${origin_host}" "${origin_port}" / 2>/dev/null || echo EXEC_FAILED)"
      if [ "${out}" = "HTTP 200" ]; then echo "OK:   ${role}: стенд доступен по адресу манифеста (${out})"
      else echo "FAIL: ${role}: стенд по адресу манифеста недоступен (${out})"; fails=$((fails + 1)); fi
    fi
  done < <(python3 -c 'import json,sys
for p in json.load(sys.stdin)["participants"]: print(p["role"], p["name"])' <<<"${json}")
  cleanup_check

  echo "     сетевых проверок: ${total}, нарушений: ${fails}, неопределённых: ${undet}"
  if [ "${fails}" -ne 0 ]; then
    echo "НАРУШЕНИЕ (${a}): границы области не подтверждены, подтверждение не выдано" >&2
    return 1
  fi
  if [ "${undet}" -ne 0 ]; then
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): неопределённые результаты (${undet}), подтверждение не выдано" >&2
    return 2
  fi
  # L4a.2: подтверждение публикуется только после подтверждённой очистки временных ресурсов этой проверки.
  local why=()
  purge_label "${check_label}" || why+=("временные ресурсы проверки не удалены за ${PURGE_S} с (остатки или ошибка чтения Docker)")
  [ ! -s "${OP_TIMEOUTS}" ] || why+=("операции docker прерваны тайм-аутом: $(wc -l <"${OP_TIMEOUTS}")")
  if [ "${#why[@]}" -ne 0 ]; then
    unclean_report "${why[@]}"
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): очистка проверки не подтверждена — подтверждение не публикуется" >&2
    return 3
  fi
  local d fp
  fp="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["fingerprint_digest"])' <<<"${json}")"
  d="$(python3 web/scripts/area_inspect.py attest "$(project "${a}")" "${a}" "${md}" "$(attest_file "${a}")" \
    "${MAX_AGE}" "${total} network checks, 0 violations" "${fp}" "${since}")" || { echo "НАРУШЕНИЕ (${a}): состояние изменилось во время проверки" >&2; return 1; }
  echo "OK:   границы области ${a} подтверждены; area_attestation ${d} (срок ${MAX_AGE} с)"
}

# --- verify -------------------------------------------------------------------------------------------------
cmd_verify() {
  need_area "$1"
  local a="$1" md out rc=0 json role name live
  md="$(python3 web/tools/stand_manifest.py digest "$(manifest_of "${a}")")" || { echo "INVALID: манифест не прошёл проверку"; rm -f "$(attest_file "${a}")"; return 1; }
  out="$(python3 web/scripts/area_inspect.py verify "$(project "${a}")" "${a}" "${md}" "$(attest_file "${a}")")" || rc=$?
  if [ "${rc}" -ne 0 ]; then echo "${out}"; return 1; fi
  # Живые проверки: маршрут и IPv6 внутри каждого участника (состояние, не видимое docker inspect).
  json="$(python3 web/scripts/area_inspect.py inspect "$(project "${a}")" "${a}" "${md}")" || { rm -f "$(attest_file "${a}")"; echo "INVALID: состояние Docker получить невозможно"; return 1; }
  while read -r role name; do
    live="$(printf 'route\nipv6\n' | docker exec -i "${name}" python3 /opt/nt-probe/probe.py batch 2>/dev/null | tr '\n' ' ' || true)"
    if [ "${live}" != "NO_DEFAULT_ROUTE IPV6_DISABLED " ]; then
      rm -f "$(attest_file "${a}")"
      echo "INVALID: живая проверка участника ${role}: ${live:-сбой exec}"
      return 1
    fi
  done < <(python3 -c 'import json,sys
for p in json.load(sys.stdin)["participants"]: print(p["role"], p["name"])' <<<"${json}")
  echo "${out}"
}

# --- selftest -----------------------------------------------------------------------------------------------
ST_FAILS=0
expect() {  # ожидаемый код, описание, команда...
  local want="$1" what="$2" got=0; shift 2
  "$@" >"/tmp/${TMP}.log" 2>&1 || got=$?
  if [ "${got}" -eq "${want}" ]; then echo "OK:   ${what} (код ${got})"
  else echo "FAIL: ${what}: ожидался код ${want}, получен ${got}"; sed 's/^/      /' "/tmp/${TMP}.log"; ST_FAILS=$((ST_FAILS + 1)); fi
  grep -E '^(FAIL|INVALID|VALID|UNDETERMINED)|НЕ ПОДТВЕРЖДЕНО' "/tmp/${TMP}.log" | head -n 3 | sed 's/^/      /' || true
}
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi; }
attest_edit() {  # файл, python-выражение над d (повреждение подтверждения для теста)
  chmod u+w "$1"
  python3 -c 'import json,sys
p=sys.argv[1]; d=json.load(open(p)); exec(sys.argv[2]); json.dump(d,open(p,"w"))' "$1" "$2"
}
recreate() { dc catalog up --detach --wait --wait-timeout 90 --no-build --force-recreate "$1" >/dev/null; }

cmd_selftest() {
  SELFTEST_ACTIVE=1
  RUN_MUTATES=1
  local a f
  for a in "${AREAS[@]}"; do cmd_down "${a}"; cmd_up "${a}"; done
  f="$(attest_file catalog)"
  echo "## 1. Обе области: проверка границ"
  for a in "${AREAS[@]}"; do expect 0 "check ${a}" cmd_check "${a}"; expect 0 "verify ${a}" cmd_verify "${a}"; done

  echo "## 2. Аннулирование подтверждения"
  docker restart "$(dc catalog ps -q zap-probe)" >/dev/null
  expect 1 "перезапуск участника zap" cmd_verify catalog
  expect 1 "повторный verify после аннулирования (подтверждения нет)" cmd_verify catalog
  expect 0 "новая проверка" cmd_check catalog
  local tmpm="/tmp/${TMP}-manifest.json"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["routes"]=d["routes"][:-1]; json.dump(d,open(sys.argv[2],"w"))' \
    web/stands/catalog/manifest.json "${tmpm}"
  expect 1 "изменение манифеста стенда" env MANIFEST_OVERRIDE="${tmpm}" bash "${SELF}" verify catalog
  rm -f "${tmpm}"
  # Проверка истечения начинается с ДЕЙСТВИТЕЛЬНОГО подтверждения (L4b): verify до срока — 0, после — 1.
  expect 0 "новая проверка с коротким сроком" env ATTEST_MAX_AGE_S=30 bash "${SELF}" check catalog
  expect 0 "подтверждение с коротким сроком действительно до истечения" cmd_verify catalog
  local left_s
  left_s="$(python3 -c 'import datetime,json,math,sys
d=json.load(open(sys.argv[1])); e=datetime.datetime.fromisoformat(d["expires_at"])
print(max(0, math.ceil((e - datetime.datetime.now(datetime.UTC)).total_seconds())))' "${f}" 2>/dev/null || echo 31)"
  sleep $((left_s + 1))
  expect 1 "истечение срока" cmd_verify catalog
  expect 0 "новая проверка" cmd_check catalog
  recreate stand
  expect 1 "пересоздание стенда" cmd_verify catalog
  expect 0 "новая проверка" cmd_check catalog
  local ex net; ex="$(dc catalog ps -q executor)"; net="$(project catalog)_area"
  docker network disconnect "${net}" "${ex}"; docker network connect "${net}" "${ex}"
  expect 1 "переподключение участника к сети без пересоздания контейнера" cmd_verify catalog
  recreate executor
  expect 0 "новая проверка" cmd_check catalog
  docker network create "${TEST_LABELS[@]}" "${TMP}-second" >/dev/null
  ex="$(dc catalog ps -q executor)"
  docker network connect "${TMP}-second" "${ex}"; docker network disconnect "${TMP}-second" "${ex}"
  docker network rm "${TMP}-second" >/dev/null
  expect 1 "временное ослабление (вторая сеть) и возврат конфигурации" cmd_verify catalog
  expect 0 "новая проверка" cmd_check catalog
  attest_edit "${f}" 'd["expires_at"]="2099-01-01T00:00:00+00:00"'
  expect 1 "изменённый файл подтверждения (продлён срок)" cmd_verify catalog
  expect 0 "новая проверка" cmd_check catalog
  chmod u+w "${f}"; head -c 100 "${f}" > "${f}.cut"; mv -f "${f}.cut" "${f}"
  expect 1 "повреждённый файл подтверждения" cmd_verify catalog
  expect 0 "новая проверка" cmd_check catalog
  # L2a: IPv6 включён, но адреса нет (addr_gen_mode=1 — без link-local). Только сетевое пространство имён
  # временного участника; настройки хоста не изменяются.
  ex="$(dc catalog ps -q executor)"
  if as_root nsenter -t "$(docker inspect -f '{{.State.Pid}}' "${ex}")" -n \
      sh -c 'echo 1 > /proc/sys/net/ipv6/conf/eth0/addr_gen_mode && echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6'; then
    sleep 1
    if docker exec "${ex}" grep -q 'eth0' /proc/net/if_inet6; then
      echo "FAIL: у eth0 появился адрес IPv6 — случай «включён без адреса» не воспроизведён"; ST_FAILS=$((ST_FAILS + 1))
    else
      echo "OK:   IPv6 на eth0 включён, адресов IPv6 нет (disable_ipv6=0, addr_gen_mode=1)"
    fi
    expect 1 "IPv6 включён без адреса на интерфейсе участника (verify)" cmd_verify catalog
  else
    echo "FAIL: изменить IPv6-состояние участника не удалось (нужны root или sudo -n)"; ST_FAILS=$((ST_FAILS + 1))
  fi
  recreate executor
  expect 0 "новая проверка" cmd_check catalog
  ex="$(dc catalog ps -q executor)"
  if as_root nsenter -t "$(docker inspect -f '{{.State.Pid}}' "${ex}")" -n \
      sh -c 'echo 0 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6'; then
    sleep 1
    expect 1 "IPv6 включён на интерфейсе участника без пересоздания (verify)" cmd_verify catalog
    expect 1 "то же — полная проверка" cmd_check catalog
  else
    echo "FAIL: изменить IPv6-состояние участника не удалось (нужны root или sudo -n)"; ST_FAILS=$((ST_FAILS + 1))
  fi
  recreate executor
  expect 0 "новая проверка" cmd_check catalog
  expect 1 "состояние Docker получить невозможно (verify)" env DOCKER_HOST=unix:///nonexistent/docker.sock bash "${SELF}" verify catalog
  expect 2 "состояние Docker получить невозможно (check)" env DOCKER_HOST=unix:///nonexistent/docker.sock bash "${SELF}" check catalog
  expect 2 "отказ контроля метода («канарейка»)" env AREA_CHECK_FAULT=control bash "${SELF}" check catalog
  expect 2 "отказ контроля «приманки»" env AREA_CHECK_FAULT=decoy bash "${SELF}" check catalog
  expect 2 "отказ контроля DNS (NORESOLVE_LOCAL без контроля не засчитывается)" env AREA_CHECK_FAULT=dns bash "${SELF}" check catalog
  expect 1 "после отказа подтверждения нет" cmd_verify catalog
  expect 0 "новая проверка" cmd_check catalog
  dc catalog down >/dev/null 2>&1; cmd_up catalog >/dev/null
  expect 1 "пересоздание сети и участников (down/up)" cmd_verify catalog

  echo "## 3. Искусственные ослабления обнаруживаются"
  docker run -d --name "${TMP}-extra" "${TEST_LABELS[@]}" --network "${net}" --read-only --cap-drop ALL "${PROBE_IMAGE}" >/dev/null
  expect 1 "посторонний контейнер в сети области" cmd_check catalog
  docker rm -f "${TMP}-extra" >/dev/null
  docker network create "${TEST_LABELS[@]}" "${TMP}-second" >/dev/null
  docker network connect "${TMP}-second" "$(dc catalog ps -q executor)"
  expect 1 "участник подключён ко второй сети" cmd_check catalog
  docker network disconnect "${TMP}-second" "$(dc catalog ps -q executor)"
  docker network rm "${TMP}-second" >/dev/null
  docker stop "$(dc catalog ps -q zap-probe)" >/dev/null
  expect 1 "участник остановлен" cmd_check catalog
  local w
  for w in published-port no-isolated not-internal executor-root; do
    cmd_down catalog
    AREA_OVERRIDES="web/areas/weak/${w}.yaml" cmd_up catalog >/dev/null
    expect 1 "ослабление ${w}" cmd_check catalog
  done
  cmd_down catalog

  echo "## 4. Восстановление штатных областей"
  cmd_up catalog >/dev/null
  for a in "${AREAS[@]}"; do expect 0 "check ${a}" cmd_check "${a}"; expect 0 "verify ${a}" cmd_verify "${a}"; done
  for a in "${AREAS[@]}"; do cmd_down "${a}"; done
  SELFTEST_ACTIVE=0
  if [ "${ST_FAILS}" -ne 0 ]; then echo "SELFTEST: ПРОВАЛ (${ST_FAILS})"; return 1; fi
  echo "SELFTEST: ПРОЙДЕН"
}

# Прерывание selftest сигналом во время проверки: обработчик удаляет области, «канарейку», контрольные
# сети и «приманку». SIGKILL и сбой демона Docker не покрываются (для них — cleanup).
cmd_selftest_interrupt() {
  local sig pid rc want left fails=0
  cmd_cleanup >/dev/null
  for sig in INT TERM; do
    want=130; [ "${sig}" = INT ] || want=143
    # Фоновое задание неинтерактивного bash стартует с игнорируемым SIGINT, а bash не может перехватить
    # сигнал, игнорируемый при запуске: обработка SIGINT восстанавливается перед exec (как у Ctrl-C в терминале).
    setsid python3 -c 'import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.execvp("bash", ["bash", *sys.argv[1:]])' \
      "${SELF}" selftest >"/tmp/${TMP}-int.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 240); do pgrep -f "${CANARY_RE}" >/dev/null && break; sleep 0.5; done
    sleep 3
    kill -s "${sig}" -- "-${pid}" 2>/dev/null || true
    rc=0; wait "${pid}" || rc=$?
    left="$(leftovers)"
    if [ -z "${left}" ] && [ "${rc}" -eq "${want}" ]; then
      echo "OK:   прерывание ${sig} во время проверки (код ${rc}): временных ресурсов и областей не осталось"
    else
      echo "FAIL: прерывание ${sig} (код ${rc}, ожидался ${want}), остатки: ${left:-нет}"; fails=$((fails + 1))
      cmd_cleanup >/dev/null || true
    fi
  done
  rm -f "/tmp/${TMP}-int.log"
  [ "${fails}" -eq 0 ]
}

case "${1:-}" in
  build) cmd_build ;;
  up) cmd_up "${2:?область}" ;;
  down) cmd_down "${2:?область}" ;;
  check) cmd_check "${2:?область}" ;;
  verify) cmd_verify "${2:?область}" ;;
  selftest) cmd_selftest ;;
  selftest-interrupt) cmd_selftest_interrupt ;;
  cleanup) cmd_cleanup ;;
  *) sed -n '2,10p' "$0" >&2; exit 2 ;;
esac
