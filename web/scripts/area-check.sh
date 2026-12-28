#!/usr/bin/env bash
# Области оценки v0.2.0 (T-024; D-025, архитектура §6.2–6.3, критерии ревью #2): развёртывание и
# подтверждение границ. Запуск на хосте Docker из корня репозитория (sudo, если docker требует root):
#   bash web/scripts/area-check.sh build                 # образы стендов, web-executor и зонда (:v02dev);
#                                                        # web-zap — готовый nulltrace-zap:v02dev (не собирается)
#   bash web/scripts/area-check.sh up|down AREA          # AREA: catalog | helpdesk
#   bash web/scripts/area-check.sh check AREA            # полная проверка; при успехе — area_attestation
#   bash web/scripts/area-check.sh verify AREA           # подтверждение действительно сейчас? (иначе аннулируется)
#   bash web/scripts/area-check.sh arm AREA execute AUDIT_ID PLAN_DIGEST   # билет area-ticket/2 (120 с) —
#   bash web/scripts/area-check.sh arm AREA admit REVISION_ID ROUTE_SET_DIGEST  # перед запуском / допуском
#   bash web/scripts/area-check.sh seal AREA AUDIT_ID    # печать area-seal/1: без неё COMPLETED не публикуется
#   bash web/scripts/area-check.sh selftest              # обе области, ослабления, аннулирование, отказы
#   bash web/scripts/area-check.sh selftest-interrupt    # прерывание selftest (INT, TERM) не оставляет ресурсов
#   bash web/scripts/area-check.sh selftest-arm          # билет: выпуск, приём исполнителем, отказы
#   bash web/scripts/area-check.sh selftest-units        # без Docker: журнал, конечная точка CLI, перезапуск демона
#   bash web/scripts/area-check.sh cleanup               # удалить остатки после аварийного завершения
#
# check:
#   1. структура (web/scripts/area_inspect.py): сеть internal + gateway_mode isolated (IPv4/IPv6), IPv6
#      выключен; у моста на хосте нет IPv4 и IPv6, кроме link-local fe80:: (допустим только при условии
#      п. 4: IPv6 на интерфейсах каждого участника выключен); ровно четыре участника (stand, executor, zap,
#      gate), каждый только в своих сетях (T-028 §28.7.1, топология A: stand-net {stand, gate}, zap-net
#      {executor, zap, gate}, ctl-net {executor, gate}) с адресами доверенной конфигурации Git (без
#      переопределений; mac_address запрещён), без портов на хосте, hardening; web-zap и gate (T-028 §19.1):
#      образы nulltrace-zap:v02dev / nulltrace-gate:v02dev, перезапусков нет, запущены строго после executor;
#      GATE_TARGET = адрес стенда в stand-net : порт манифеста, слушатели gate — его адреса в zap-net и ctl-net;
#   2. контроль метода: синтетическая «канарейка» хоста достижима из обычной internal-сети через адрес моста;
#   3. контроль «приманки»: контейнер в обычной bridge-сети (место сервисов NULLTRACE) отвечает из своей сети;
#   4. изнутри КАЖДОГО участника (одним пакетом, probe.py batch): нет маршрута по умолчанию; нет IPv6 на
#      интерфейсах; «канарейка» недоступна ни по одному адресу хоста; нет пути к внешнему адресу
#      (документационный 192.0.2.1); недоступны «приманка» и участники другой области; имена служб NULLTRACE
#      и чужого стенда не разрешаются. Недоступность засчитывается только как NOROUTE / NORESOLVE /
#      NORESOLVE_LOCAL (SERVFAIL встроенного DNS Docker без рекурсии, см. probe.py name) — последнее лишь
#      при положительном контроле DNS в том же участнике: имя стенда области разрешается. Неопределённые
#      исходы (TIMEOUT, HOSTUNREACH, DNSERROR, ERROR, сбой exec) — не недоступность. В web-zap нет python3:
#      пакет выполняет временный зонд в его сетевом пространстве (T-028 §10: docker run --network container:,
#      read-only, cap_drop ALL, uid 65534, без томов и секретов — файлов, процессов и ключа API ZAP у него нет);
#   5. отрицательный контроль топологии (AG-06): из executor и zap адрес стенда — NOROUTE, имя стенда не
#      разрешается; из zap и stand управление gate (ctl-net) — NOROUTE; из stand — адреса gate вне stand-net;
#      положительный DNS-контроль: executor — имя web-zap, zap — имя gate, stand и gate — имя стенда.
#      Положительный контроль: из gate стенд доступен по адресу и порту манифеста (HTTP 200);
#      фактический web-executor: uid/gid, ответ по своему сокету, стенд области, шлюз закрыт;
#   5a. через прокси web-zap (T-028 §10): из executor запросы в абсолютной форме к web-zap:8090 с Connection: close,
#      ответ читается до конца (обмен завершён до следующего). Стенд по IP через web-zap без разрешения
#      gate — 502 (web-zap маршрута к стенду не имеет, gate в DRAINING не слушает 3128).
#      Недостижимость — только ответ 502 без маркера цели (E17; достижимая цель не-HTTP — 502 с её маркером в теле,
#      E19): «канарейка» по каждому адресу хоста, «приманка», внешний адрес TEST-NET-1, стенд другой области.
#      ZAP-06, ZAP-09: трафик отправляется только после ответа исполнителя quiesced = true (≤ ZAP_QUIESCE_WAIT_S):
#      под блокировкой движка — активного прогона нет, флаг zap_unproven поднят не окончательно и есть маркер pending
#      этого check; пока маркер есть, флаг не снимается и задание не запускается — проверочный и рабочий трафик ZAP не
#      пересекаются. ping.available = false этого не доказывает (retire при активном прогоне). Иначе — UNDETERMINED;
#   5b. gate (T-028 §28.7.4, §28.7.6): boot двумя путями (первая строка журнала контейнера и /v1/state через
#      исполнителя) совпадает; до прогона DRAINING и quiesced, в /proc/net/tcp gate слушает только ctl:3129
#      (единственное точное исключение — один сокет Docker DNS 127.0.0.11); положительный контроль через gate
#      (web/scripts/gate_probe.py внутри исполнителя — ключи контейнер не покидают): run/begin → слушают ровно
#      ctl:3129 и zap-net:3128 → upstream web-zap = gate → запрос без токена 403 → запрос с разрешением 200 и
#      повтор тем же токеном 403 → run/end, quiesced ≤ 8 с → снова DRAINING; учёт: критерии 1–9, ровно один
#      допуск и одно полное соединение, peer_mac = MAC стенда; независимый счётчик стенда (docker logs, строки
#      `request`, без штатного healthcheck) вырос ровно на 1;
#   6. только при полном успехе и неизменном отпечатке — файл подтверждения (ATTEST_DIR, 0444, с gate_boot);
#   7. (T-028 §19.1) завершение изменяющей фазы: маркер pending проверки снимается по критерию on_exit (иначе
#      исполнитель не снимает zap_unproven); verify; area-zap-clear/1 для текущего экземпляра исполнителя и ожидание
#      ping.available = true (исполнитель сам проверяет web-zap и начинает новую пустую сессию — записи проверок 5a
#      удаляются). Отказ — область аннулируется, код 2. Вложенный check прогона, ведущего журнал pending-* (selftest),
#      area-zap-clear/1 не выпускает (сообщение; исполнитель остаётся available=false).
# check сначала аннулирует прежнее подтверждение. Коды: 0 — границы подтверждены; 1 — нарушение;
# 2 — подтвердить невозможно (Docker, область, контроль метода или «приманки», неопределённые исходы).
# При 1 и 2 подтверждение не выдаётся.
#
# verify — проверка ТЕКУЩЕГО состояния (не доказательство непрерывной изоляции): area_inspect.py verify
# (целостность файла, срок, структура, отпечаток, события Docker после начала проверки) и живые проверки
# маршрута и IPv6 внутри каждого участника (web-zap — снимок сетевого /proc через sh и cat, оценка probe.py netdump на
# хосте; новых контейнеров verify не создаёт). Любое несоответствие — файл удаляется, код 1.
#
# AREA_CHECK_FAULT=control|decoy|dns|pending|unclean-write|annul|annul-nomarker|publish|selftest-leftover|zap-clear — внедрение отказа контрольной
# проверки, записи маркера/диагностики (L4a.3), удаления, маркера аннулирования или публикации билета (L4a.4; только
# для тестов); может лишь
# привести к отказу (код 2), но не к выдаче подтверждения.
#
# Участник executor — фактический web-executor с закрытым шлюзом (T-027): сетевые проверки выполняются
# изнутри него (probe.py смонтирован только для чтения), плюс проверка процесса и шлюза (executor_selfcheck).
# Участник zap — web-zap (T-028, сервис zap-proxy: имя «zap» зарезервировано за службой NULLTRACE). Внешние системы и
# реальные службы хоста не используются: «канарейка» и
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
# L4a.3: до первой изменяющей операции прогон записывает постоянный маркер ${ATTEST_DIR}/pending-<прогон>.txt
# (не записан — изменяющие операции не начинаются, код 2); операции, прерванные тайм-аутом, дописываются в него.
# Маркер снимается при выходе только после подтверждённой очистки. Маркеры обоих видов: check и arm отказывают,
# исполнитель не принимает билет. up, down, check, verify, arm, cleanup и selftest выполняются по одному (flock
# ${ATTEST_DIR}/area-check.lock).
# L4a.4: маркер — журнал операций (op-start до запроса, op-end после ответа) с исходной конечной точкой Docker и
# демоном (pid, время запуска); при неподтверждённой очистке он остаётся рядом с файлом диагностики. Маркер пишут
# check, selftest и самостоятельные up, down, cleanup (review #9 A). При выходе и в cleanup — один критерий
# доказанного завершения (journal_verdict: структура маркера и журнала, op-end у каждой операции, без тайм-аутов).
# Восстановление — `cleanup`: удаляет ресурсы; маркер снимает, только если завершение ДОКАЗАНО: (1) все ресурсы
# проверок и областей прочитаны без ошибок и их нет; (2) маркер структурно корректен (journal_verdict; иначе — не
# доказательство); (3) прогон завершён: нет его основного процесса (pid и время запуска), процессов с идентификатором
# прогона (обёртки docker) и не занята его блокировка; (4) CLI обращается к исходной конечной точке; (5) у каждой
# операции журнала есть op-end и тайм-аутов нет (конечная точка — по разрешению самого CLI; DOCKER_HOST вместе с
# DOCKER_CONTEXT — неопределённость) — иначе (обёртка убита до записи, тайм-аут) только перезапуск
# ИСХОДНОГО демона (записанный демон не работает, конечную точку обслуживает демон, запущенный позже) или процедура
# оператора после проверки: AREA_CHECK_ACK_UNCONFIRMED=<прогон> bash web/scripts/area-check.sh cleanup. Файл
# диагностики без журнала — только решение оператора. Сериализация (fd 9) переменными окружения не отменяется;
# вложенный вызов наследует уже взятую блокировку; «свои» маркеры — только прогонов-предков (процессы area-check.sh).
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
PENDING="${ATTEST_DIR}/pending-${TMP}.txt"  # L4a.3: постоянный маркер незавершённой изменяющей операции
SERIAL_LOCK="${ATTEST_DIR}/area-check.lock"  # L4a.3: check/verify/arm/cleanup/selftest — по одному
SERIAL_WAIT_S="${AREA_CHECK_SERIAL_WAIT_S:-300}"
DOCKER_OP_TIMEOUT_S="${AREA_CHECK_DOCKER_TIMEOUT_S:-240}"
LOCK_WAIT_S="${AREA_CHECK_LOCK_WAIT_S:-300}"
PURGE_S=60
ARM_FRESH_S="${AREA_CHECK_ARM_FRESH_S:-900}"  # arm: подтверждение не старше (только уменьшение — для тестов)
[[ "${ARM_FRESH_S}" =~ ^[0-9]+$ ]] && [ "${ARM_FRESH_S}" -le 900 ] || ARM_FRESH_S=900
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
  # fd 9 (блокировка сериализации) операциям не передаётся: пережившая скрипт операция учитывается маркером.
  # L4a.4: при записанном маркере (RUN_MUTATES=1) операция журналируется в нём: `op-start` — до отправки запроса
  # (не записано или маркера уже нет — операция не выполняется, код 125), `op-end <код>` — после ответа. Операция без `op-end` (обёртка
  # убита) или прерванная тайм-аутом — завершение не доказано.
  setsid -w flock -s "${RUN_LOCK}" bash -c '
    id="$(date +%s%N)-$$"
    if [ "$3" = 1 ]; then { [ -f "$2" ] && echo "op-start: ${id} docker ${4:-} ${5:-}" >>"$2"; } || exit 125; fi
    timeout -k 10 "$1" docker "${@:4}"; rc=$?
    if [ "$3" != 1 ] || [ -f "$2" ]; then  # журнал не создаётся заново (маркер без заголовка — не доказательство)
      if [ "${rc}" -eq 124 ] || [ "${rc}" -eq 137 ]; then echo "timeout: $(date -u +%FT%TZ) ${1}s: docker ${4:-} ${5:-}" >>"$2"; fi
      if [ "$3" = 1 ]; then echo "op-end: ${id} ${rc}" >>"$2"; fi
    fi
    exit "${rc}"' _ "${DOCKER_OP_TIMEOUT_S}" "${OP_TIMEOUTS}" "${RUN_MUTATES}" "$@" 9>&-
}
op_timeouts() {  # число операций, прерванных тайм-аутом, в файле (по умолчанию — текущего прогона)
  local n; n="$(grep -c '^timeout: ' "${1:-${OP_TIMEOUTS}}" 2>/dev/null)"; echo "${n:-0}"
}
# L4a.4 (review #9 C): единый вердикт по маркеру pending прогона — для on_exit и cleanup. Вывод: `OK <N>` (N —
# признаки недоказанного завершения: операции без `op-end`, с `op-end` 124/137 (тайм-аут — независимо от строки
# `timeout:`, review #10) и строки `timeout:`) или `BAD <причина>`.
# Структура: первая строка — заголовок; поля run, epoch, pid, pidstart, lock, endpoint, daemon — каждое ровно один раз,
# до журнала, в формате (run — имя прогона, pid — из имени, lock — /tmp/<прогон>.lock, endpoint — без пробелов,
# daemon — `<pid> <время>` или `unknown`); затем только `op-start: <id> docker ...` (id уникален),
# `op-end: <id> <код>` (ровно одна на начатую операцию, после неё) и `timeout: ...`. Иное — BAD (не доказательство).
journal_verdict() {  # файл, прогон
  local v
  if [ -f "$1" ] && [ -r "$1" ] && v="$(awk -v run="$2" '
    function setbad(x) { if (bad == "") bad = x }
    NR == 1 { if ($0 != "area-check: незавершённая изменяющая операция") setbad("заголовок"); next }
    /^(run|epoch|pid|pidstart|lock|endpoint|daemon): / {
      k = substr($0, 1, index($0, ":") - 1); v = substr($0, length(k) + 3)
      if (k in f) setbad("поле " k " повторяется"); if (ops) setbad("поле " k " после журнала"); f[k] = v; next }
    /^op-start: [0-9]+-[0-9]+ docker( |$)/ {
      ops = 1; if ($2 in s) setbad("повтор op-start"); s[$2] = 1; next }
    /^op-end: [0-9]+-[0-9]+ [0-9]+$/ {
      ops = 1; if (!($2 in s)) setbad("op-end без op-start"); if ($2 in e) setbad("повтор op-end"); e[$2] = 1
      if ($3 == 124 || $3 == 137) n++  # завершение по тайм-ауту (TERM/KILL) — не доказано, даже без строки timeout:
      next }
    /^timeout: / { ops = 1; n++; next }
    { setbad("посторонняя строка " NR) }
    END {
      p = run; sub(/.*-/, "", p)
      if (bad == "") {
        if (run !~ /^nt-v02dev-areacheck-[0-9]+$/ || f["run"] != run) bad = "run"
        else if (f["epoch"] !~ /^[0-9]+$/) bad = "epoch"
        else if (f["pid"] != p) bad = "pid"
        else if (f["pidstart"] !~ /^[0-9]+$/) bad = "pidstart"
        else if (f["lock"] != "/tmp/" run ".lock") bad = "lock"
        else if (f["endpoint"] !~ /^[^ ]+$/) bad = "endpoint"
        else if (f["daemon"] != "unknown" && f["daemon"] !~ /^[0-9]+ [0-9]+$/) bad = "daemon"
      }
      if (bad != "") { print "BAD " bad; exit }
      for (k in s) if (!(k in e)) n++
      print "OK " n + 0
    }' "$1" 2>/dev/null)" && [[ "${v}" =~ ^(OK\ [0-9]+|BAD\ .+)$ ]]; then
    echo "${v}"
  else
    echo "BAD журнал не читается"
  fi
}
project() { echo "nulltrace-v02dev-area-$1"; }
manifest_of() { echo "${MANIFEST_OVERRIDE:-web/stands/$1/manifest.json}"; }
attest_file() { echo "${ATTEST_DIR}/$1.json"; }
ticket_file() { echo "${ATTEST_DIR}/$1.ticket.json"; }
zapclear_file() { echo "${ATTEST_DIR}/$1.zap-clear.json"; }  # area-zap-clear/1 (T-028 §19.1)
seal_file() { echo "${ATTEST_DIR}/$1.seal.json"; }  # area-seal/1 (T-028 §28.7.14)
watch_file() { echo "${ATTEST_DIR}/$1.watch"; }     # журнал наблюдателя области (arm execute → seal)
# Предельный срок наблюдателя: билет 120 + T_end 900 + очистка 60 + запас стадий 60 + S_seal 120 с = 1260 < 1500.
WATCH_MAX_S=1500
WATCH_RE='area_seal\.py watch '
WATCH_AREA=""  # arm начал наблюдение, но билет ещё не выпущен: при выходе наблюдатель останавливается
ZAP_IMAGE="nulltrace-zap:v02dev"
ZAP_PORT=8090
GATE_PROXY_PORT=3128  # gate в zap-net (T-028 §28.7.1)
GATE_CTL_PORT=3129    # управление gate в ctl-net
ZAP_CLEAR_WAIT_S=30
ZAP_QUIESCE_WAIT_S=30  # ZAP-06, ZAP-09: ожидание quiesced = true исполнителя до трафика через web-zap
AREA_WAIT_S=180  # up --wait: web-zap готов (healthcheck) за start_period 90 с + запуск JVM
# Аннулирование области: подтверждение и билет. Постусловие — обоих файлов нет (review #9 E). Исходы (review #10 п. 3):
#  0 — аннулировано: файлов нет;
#  1 — НЕ аннулировано, но прежний билет не будет принят (защита): маркер unclean-annul-<область>-<прогон>.txt
#      (исполнитель не принимает билет, check и arm отказывают; снимает cleanup, когда файлов области больше нет)
#      или — если маркер не записан — подтверждённый останов исполнителя области (билет привязан к instance, который
#      меняется при каждом запуске). Останов — защитная операция без создания ресурсов, выполняется и без маркера pending;
#  2 — КРИТИЧЕСКИЙ ОТКАЗ: файлы не удалены, маркер не записан, останов исполнителя не подтверждён.
# Сообщения различают исходы; об аннулировании сообщается только при коде 0.
# AREA_CHECK_FAULT=annul — файлы не удаляются; annul-nomarker — и маркер не записывается.
# area-zap-clear/1 удаляется попутно и в постусловие не входит: без подтверждения области с тем же digest исполнитель
# его не принимает (T-028 §19.1), а флаг, уже снятый экземпляром, файлом не управляется.
annul() {
  local a="$1" m
  watch_stop "${a}"  # без подтверждения печать невозможна: наблюдатель и прежняя печать не нужны
  rm -f "$(zapclear_file "${a}")" "$(seal_file "${a}")" 2>/dev/null || true
  case "${FAULT}" in annul|annul-nomarker) ;; *) rm -f "$(attest_file "${a}")" "$(ticket_file "${a}")" 2>/dev/null ;; esac
  [ -e "$(attest_file "${a}")" ] || [ -e "$(ticket_file "${a}")" ] || return 0
  m="${ATTEST_DIR}/unclean-annul-${a}-${TMP}.txt"
  if [ "${FAULT}" != annul-nomarker ] \
      && { echo "area-check: аннулирование не удалось"; echo "kind: annul"; echo "area: ${a}"; echo "run: ${TMP}"; } >"${m}" 2>/dev/null; then
    echo "НЕ АННУЛИРОВАНО: подтверждение/билет ${a} не удалены — записан маркер ${m} (билет не принимается)" >&2
    return 1
  fi
  rm -f "${m}" 2>/dev/null
  if executor_stopped "${a}"; then
    echo "НЕ АННУЛИРОВАНО: подтверждение/билет ${a} не удалены и маркер не записан — исполнитель области остановлен" \
      "(прежний билет не принимается); каталог ${ATTEST_DIR} требует проверки оператором" >&2
    return 1
  fi
  echo "КРИТИЧЕСКИЙ ОТКАЗ АННУЛИРОВАНИЯ: подтверждение/билет ${a} не удалены, маркер не записан, остановка исполнителя" \
    "не подтверждена — немедленно остановите область вручную (docker compose -p $(project "${a}") stop executor)" >&2
  return 2
}
executor_stopped() {  # область — остановить исполнителя и подтвердить, что он не работает (ошибка чтения — нет)
  local DOCKER_OP_TIMEOUT_S=30 id st
  dc "$1" stop -t 5 executor >/dev/null 2>&1
  id="$(dc "$1" ps -aq executor 2>/dev/null)" || return 1
  [ -n "${id}" ] || return 0  # контейнера исполнителя нет
  st="$(docker inspect -f '{{.State.Running}}' "${id}" 2>/dev/null)" || return 1
  [ "${st}" = false ]
}
dc() {
  local a="$1"; shift
  local extra=(); for f in ${AREA_OVERRIDES:-}; do extra+=(-f "${f}"); done
  # Каталог подтверждений монтируется исполнителю только для чтения (контракт §7 п. 3).
  mkdir -p "${ATTEST_DIR}"; NT_ATTEST_DIR="$(cd "${ATTEST_DIR}" && pwd)"; export NT_ATTEST_DIR
  docker compose --progress quiet -p "$(project "${a}")" -f "web/areas/${a}.yaml" "${extra[@]}" "$@"
}
need_area() {
  local a; for a in "${AREAS[@]}"; do [ "${a}" = "$1" ] && return 0; done
  echo "неизвестная область: $1" >&2; exit 2
}
# Фактический web-executor (T-027, review #5): процесс от uid 10021 / gid 10020, отвечает по своему сокету,
# стенд свой; admit без билета отклоняется (AREA_UNCONFIRMED). Ответ ping — не разрешение исполнения.
# Режим instance (для arm): те же проверки пользователя и стенда, вывод — `INSTANCE <uuid>` экземпляра.
# Режим available (T-028 §19.1): вывод — `AVAILABLE True|False <uuid>` (ping.available и instance).
# Режим pending (T-028 §28.7.14; 4-й аргумент — audit_id): вывод — `PENDING <привязка JSON>` ожидаемой печати или
# `STATE <состояние задания>` (UNKNOWN — задания нет).
# Режим quiesced (T-028 ZAP-09): вывод — `QUIESCED True|False <uuid>` (операция quiesced и instance ответа).
EXECUTOR_USER="10021:10020"
EXECUTOR_SOCKET="/run/nulltrace-web/executor.sock"
executor_selfcheck() { executor_query "$1" selfcheck "$2" "$3" "$4"; }  # контейнер, stand_id, manifest_digest, route_id
executor_query() {  # контейнер, режим (selfcheck|instance|available|quiesced|pending), stand_id, [manifest_digest, route_id]
  local user
  user="$(docker inspect -f '{{.Config.User}}' "$1" 2>/dev/null || echo INSPECT_FAILED)"
  [ "${user}" = "${EXECUTOR_USER}" ] || { echo "USER ${user:-root}"; return 0; }
  docker exec -i "$1" python3 - "${EXECUTOR_SOCKET}" "$2" "$3" "${4:-}" "${5:-}" 2>/dev/null <<'PY' || echo EXEC_FAILED
import json, os, socket, sys, uuid
path, mode, area, md, route = sys.argv[1:6]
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
if mode == "instance":
    print("INSTANCE", ping["instance"]); sys.exit()
if mode == "available":
    print("AVAILABLE", ping.get("available") is True, ping["instance"]); sys.exit()
if mode == "quiesced":
    q = ask({"v": 2, "op": "quiesced"})
    print("QUIESCED", q.get("ok") is True and q.get("quiesced") is True, q.get("instance")); sys.exit()
if mode == "pending":
    q = ask({"v": 2, "op": "seal_pending"})
    if q.get("ok") is not True:
        print("PENDING_FAILED", q.get("error")); sys.exit()
    if q["pending"] is not None:
        print("PENDING", json.dumps(q["pending"])); sys.exit()
    audit = md or str(uuid.UUID(int=0))
    print("STATE", ask({"v": 2, "op": "status", "instance": ping["instance"], "audit_id": audit}).get("state")); sys.exit()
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
zap_netns() {  # контейнер web-zap, команда зонда... — одноразовый зонд в сетевом пространстве web-zap (T-028 §10)
  docker run --rm -i "${CHECK_LABELS[@]}" --network "container:$1" --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --user 65534:65534 "${PROBE_IMAGE}" python3 /opt/nt-probe/probe.py "${@:2}"
}
ensure_secrets() {  # локальные секреты областей (вне Git): учётные данные helpdesk, ключи API web-zap, gate_key
  [ -e web/.secrets-v02dev/helpdesk/stand_credentials.json ] && [ -e web/.secrets-v02dev/catalog/stand_credentials.json ] \
    && [ -e web/.secrets-v02dev/catalog/zap_api_key ] \
    && [ -e web/.secrets-v02dev/helpdesk/zap_api_key ] && [ -e web/.secrets-v02dev/catalog/gate_key ] \
    && [ -e web/.secrets-v02dev/helpdesk/gate_key ] || bash web/scripts/generate-stand-secrets.sh >/dev/null
}
# Управление gate изнутри исполнителя (web/scripts/gate_probe.py; T-028 §28.7.3): контейнер executor, адрес gate
# в ctl-net, команда... — строка JSON. Ключи gate_key и zap_api_key остаются в контейнере исполнителя.
gate_probe() {
  docker exec -i -e "GATE_CTL=$2" "$1" python3 - "${@:3}" <web/scripts/gate_probe.py 2>/dev/null || true
}
# Слушающие сокеты gate (/proc/net/tcp, tcp6) по режиму: контейнер gate, DRAINING|OPEN|IDLE (GATE-I03: и без TCP-соединений), ctl IP, proxy IP.
gate_listeners() {
  docker exec "$1" python3 -c 'for f in ("net/tcp", "net/tcp6"):
    print("== " + f)
    print(open("/proc/" + f).read(), end="")' </dev/null 2>/dev/null \
    | python3 web/scripts/area_inspect.py listeners "$2" "$3" "$4" || true
}
# Штатный healthcheck образа стенда (HEALTHCHECK: GET /healthz с 127.0.0.1 внутри контейнера) — единственная строка
# `request`, исключаемая из независимого счёта; обращение к /healthz с иного адреса считается (GATE-I02).
STAND_HC='request GET /healthz 200 src=127.0.0.1'
# Независимый счётчик обращений к стенду: строки `request` журнала стенда, кроме штатного healthcheck.
stand_requests() {
  docker logs "$1" 2>&1 | grep '^request ' | grep -vcxF "${STAND_HC}" || true
}
# Адреса и имена участников из inspect (JSON stdin) — одной строкой.
area_addresses() {
  python3 -c 'import json,sys
d=json.load(sys.stdin); p={x["role"]: x for x in d["participants"]}
def ip(r, n): return (p.get(r, {}).get("ips") or {}).get(n) or "-"
def name(r): return p.get(r, {}).get("name") or "-"
mac = [e.get("MacAddress") for e in (p.get("stand", {}).get("endpoints") or {}).values()]
print(name("executor"), name("zap"), name("gate"), name("stand"), ip("stand","stand-net"), ip("gate","stand-net"),
      ip("gate","zap-net"), ip("gate","ctl-net"), ip("executor","zap-net"), ip("executor","ctl-net"), ip("zap","zap-net"),
      mac[0] if len(mac) == 1 and mac[0] else "-", (p.get("gate") or {}).get("container_id") or "-")'
}

cmd_build() {
  local DOCKER_OP_TIMEOUT_S=0  # сборка образов не ограничивается по времени (временных ресурсов не создаёт)
  ensure_secrets
  # web-zap не собирается: apk upgrade в lab/zap/Dockerfile делает сборку невоспроизводимой (T-028).
  docker image inspect "${ZAP_IMAGE}" >/dev/null 2>&1 \
    || { echo "НЕТ ОБРАЗА ${ZAP_IMAGE}: соберите его потоком лаборатории (V02DEV_LAB=1 bash scripts/v02dev/dc.sh build zap)" >&2; return 2; }
  # Зонд проверок (web/probe): участником области не является (T-028) — собирается отдельно.
  docker build --quiet -t "${PROBE_IMAGE}" web/probe >/dev/null
  local a; for a in "${AREAS[@]}"; do dc "${a}" build; done
  # Негативный стенд (T-027, web/areas/negative/catalog.yaml) — только образ; запускается web-mode-check.sh.
  AREA_OVERRIDES=web/areas/negative/catalog.yaml dc catalog build stand
  echo "OK:   образы $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^nulltrace-(stand|area|web-executor)|^nulltrace-zap:v02dev$' | sort | tr '\n' ' ')"
}

cmd_up() {
  need_area "$1"
  ensure_secrets
  dc "$1" up --detach --wait --wait-timeout "${AREA_WAIT_S}" --no-build
}

cmd_down() {
  need_area "$1"
  dc "$1" down --volumes --remove-orphans >/dev/null 2>&1 || true
  annul "$1"
}

# L4a.3, L4a.4: up, down, check, verify, arm, cleanup и selftest выполняются по одному на каталог подтверждений
# (flock, fd 9). Вложенный вызов цепочки (selftest → check) наследует fd 9 с уже взятой блокировкой: flock на том же
# открытом файле проходит сразу. Переменные окружения сериализацию не отменяют: иной процесс берёт блокировку сам.
serialize() {
  local held=""
  [ ! -e /proc/$$/fd/9 ] || held="$(readlink /proc/$$/fd/9 2>/dev/null)"
  if [ -n "${held}" ] && [ "${held}" = "$(readlink -f "${SERIAL_LOCK}" 2>/dev/null)" ] && flock -x -n 9 2>/dev/null; then
    return 0
  fi
  if ! { mkdir -p "${ATTEST_DIR}" && exec 9>>"${SERIAL_LOCK}" && flock -x -w "${SERIAL_WAIT_S}" 9; } 2>/dev/null; then
    echo "НЕ ПОДТВЕРЖДЕНО: другой запуск area-check выполняется (${SERIAL_LOCK}) или блокировка недоступна" >&2
    exit 2
  fi
}
# L4a.4: прогон «свой» (его маркеры не мешают этой цепочке), только если его pid — этот процесс или предок, который
# выполняет area-check.sh, с тем же временем запуска, что в маркере. Переменным окружения не доверяется.
own_run() {  # прогон, [время запуска из маркера]
  local pid="${1##*-}" p=$$
  [[ "${1}" =~ ^nt-v02dev-areacheck-[0-9]+$ ]] || return 1
  while [ -n "${p}" ] && [ "${p}" -gt 1 ]; do
    if [ "${p}" = "${pid}" ]; then
      tr '\0' ' ' <"/proc/${p}/cmdline" 2>/dev/null | grep -q 'area-check\.sh' || return 1
      [ -z "${2:-}" ] || [ "$(proc_start "${p}")" = "$2" ]
      return
    fi
    p="$(awk '/^PPid:/ {print $2}' "/proc/${p}/status" 2>/dev/null)"
  done
  return 1
}
# Конечная точка Docker, с которой работает CLI (review #9 D): её разрешает сам CLI (`docker context inspect` без
# имени — текущий контекст с учётом --host/DOCKER_HOST, DOCKER_CONTEXT, currentContext в DOCKER_CONFIG), правила не
# воспроизводятся здесь. Неопределённость — код 1 (автоматическое восстановление запрещено):
#  - заданы и DOCKER_HOST, и DOCKER_CONTEXT: документация CLI противоречит коду (таблица переменных — приоритет у
#    DOCKER_CONTEXT; resolveContextName — у DOCKER_HOST; CLI 29.10.1 выбирает DOCKER_HOST) — зависит от версии;
#  - ответ CLI — ошибка, пустой или не одна строка; задан DOCKER_HOST, а CLI сообщает другую точку.
cli_endpoint() {
  local h
  [ -z "${DOCKER_HOST:-}" ] || [ -z "${DOCKER_CONTEXT:-}" ] || return 1
  h="$(command docker context inspect --format '{{.Endpoints.docker.Host}}' 2>/dev/null)" || return 1
  [ -n "${h}" ] && [ "$(wc -l <<<"${h}")" -eq 1 ] || return 1
  [ -z "${DOCKER_HOST:-}" ] || [ "${h}" = "${DOCKER_HOST}" ] || return 1
  echo "${h}"
}
proc_epoch() {  # время запуска процесса (секунды эпохи); код 1 — процесса нет, 2 — время не определено
  [ -e "/proc/$1" ] || return 1
  local s; s="$(ps -o lstart= -p "$1" 2>/dev/null)" && [ -n "${s}" ] || return 2
  date -d "${s}" +%s 2>/dev/null || return 2
}
daemon_identity() {  # «pid время_запуска» демона CLI; не определён — код 1
  local pid start
  pid="$(cli_daemon_pid)" || return 1
  start="$(proc_epoch "${pid}")" || return 1
  echo "${pid} ${start}"
}

# L4a.3: до первой изменяющей операции Docker — постоянный маркер pending-<прогон>.txt в каталоге подтверждений;
# не записан — изменяющие операции не начинаются. Операции, прерванные тайм-аутом, дописываются в маркер (строки
# `timeout:`), операции — журналом `op-start`/`op-end` (L4a.4). Маркер снимается при выходе только после
# подтверждённой очистки (иначе остаётся, рядом — файл диагностики unclean-*.txt). Пока маркер есть, check и arm
# отказывают, а исполнитель не принимает билет; после SIGKILL снимается только `cleanup` (условия — clear_markers).
begin_mutation() {
  [ "${RUN_MUTATES}" = 1 ] && return 0
  local tmp="${ATTEST_DIR}/.pending-${TMP}.tmp"
  if [ "${FAULT}" = pending ] || ! mkdir -p "${ATTEST_DIR}" 2>/dev/null || ! {
      echo "area-check: незавершённая изменяющая операция"
      echo "run: ${TMP}"
      echo "epoch: $(date +%s)"
      echo "pid: $$"
      echo "pidstart: $(proc_start $$)"
      echo "lock: ${RUN_LOCK}"
      # L4a.4: исходная конечная точка и демон — после аварии подключение CLI могло измениться.
      echo "endpoint: $(cli_endpoint || echo unknown)"
      echo "daemon: $(daemon_identity || echo unknown)"
      grep '^timeout: ' "${OP_TIMEOUTS}" 2>/dev/null || true
    } >"${tmp}" 2>/dev/null || ! mv -f "${tmp}" "${PENDING}" 2>/dev/null; then
    rm -f "${tmp}" 2>/dev/null
    echo "НЕ ПОДТВЕРЖДЕНО: маркер незавершённой операции ${PENDING} не записан — изменяющие операции Docker не начинаются" >&2
    return 1
  fi
  rm -f "${OP_TIMEOUTS}"
  OP_TIMEOUTS="${PENDING}"
  RUN_MUTATES=1
}
# Причина, по которой завершение операций этого прогона не доказано (пусто — доказано): при записанном маркере —
# journal_verdict (on_exit и публикация подтверждения в check), до маркера — операции, прерванные тайм-аутом.
run_ops_unproven() {
  if [ "${RUN_MUTATES}" = 1 ]; then
    local v; v="$(journal_verdict "${PENDING}" "${TMP}")"
    case "${v}" in
      "OK 0") ;;
      OK\ *) echo "операций без доказанного завершения (без op-end, тайм-аут, код 124/137): ${v#OK }" ;;
      *) echo "журнал операций некорректен: ${v#BAD }" ;;
    esac
  elif [ "$(op_timeouts)" -ne 0 ]; then
    echo "операции docker прерваны тайм-аутом: $(op_timeouts)"
  fi
}
proc_start() { cut -d' ' -f22 "/proc/$1/stat" 2>/dev/null; }  # время запуска процесса (такты с загрузки)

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
  # Маркер pending прогона (журнал операций) при этом сохраняется всегда (L4a.4); файл — диагностика рядом с ним.
  # Возвращает 1, если файл не записан.
  local f="${ATTEST_DIR}/unclean-${TMP}.txt" DOCKER_OP_TIMEOUT_S=20 r nto written=0
  nto="$(op_timeouts)"
  mkdir -p "${ATTEST_DIR}" 2>/dev/null
  rm -f "${ATTEST_DIR}"/*.ticket.json 2>/dev/null  # билеты всех областей недействительны
  # AREA_CHECK_FAULT=unclean-write (регрессия L4a.3) — модель отказа записи файла диагностики.
  if [ "${FAULT}" != unclean-write ] && {
    echo "area-check: ОЧИСТКА НЕ ПОДТВЕРЖДЕНА"
    echo "run: ${TMP}"
    echo "epoch: $(date +%s)"
    [ "${KEEP_LOCK}" != 1 ] || echo "lock: ${RUN_LOCK}"
    echo "timeouts: ${nto}"
    echo "время: $(date -u +%FT%TZ); метка: ${RUN_LABEL}; область: ${CURRENT_AREA:--}"
    for r in "$@"; do echo "причина: ${r}"; done
    grep '^timeout: ' "${OP_TIMEOUTS}" 2>/dev/null | sed 's/^timeout: /операция: /'
    echo "контейнеры с меткой прогона: $(docker ps -aq --filter "label=${RUN_LABEL}" 2>&1 | tr '\n' ' ')"
    echo "сети с меткой прогона: $(docker network ls -q --filter "label=${RUN_LABEL}" 2>&1 | tr '\n' ' ')"
    echo "восстановление: bash web/scripts/area-check.sh cleanup (условия — в заголовке area-check.sh)"
  } >"${f}" 2>/dev/null; then
    written=1
  else
    rm -f "${f}" 2>/dev/null
    # Fail-closed (L4a.3): маркер pending прогона остаётся — check и arm отказывают и в следующих запусках.
    echo "ВНИМАНИЕ: файл диагностики ${f} не записан — сохраняется маркер ${PENDING}" >&2
  fi
  echo "ОЧИСТКА НЕ ПОДТВЕРЖДЕНА: $*; подтверждение области ${CURRENT_AREA:--} аннулировано; диагностика: ${f}" >&2
  [ "${written}" = 1 ]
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
  [ -z "${WATCH_AREA}" ] || watch_stop "${WATCH_AREA}"
  # Области selftest удаляются до решения о маркере: их операции журналируются в маркер, пока он существует.
  if [ "${SELFTEST_ACTIVE}" = 1 ]; then
    local a; for a in "${AREAS[@]}"; do cmd_down "${a}"; done
  fi
  # Тот же критерий доказанного завершения, что у cleanup (journal_verdict, review #9 B): маркер снимается, только
  # если журнал корректен и все операции завершены.
  local why_ops; why_ops="$(run_ops_unproven)"
  [ -z "${why_ops}" ] || unclean+=("${why_ops}")
  # L4a.4-H: маркер тестового режима снимается, только если очистка ФАКТИЧЕСКИ подтверждена — ресурсов проверок и
  # областей, подтверждений, билетов и «канарейки» нет (ошибка чтения Docker — остаток); завершённого журнала мало.
  if [ "${RUN_MUTATES}" = 1 ] && [ "${PENDING##*/}" = "selftest-${TMP}.txt" ]; then
    local st_left; st_left="$(resource_leftovers)"
    [ -z "${st_left}" ] || unclean+=("очистка тестового режима не подтверждена: $(tr '\n' ';' <<<"${st_left}")")
  fi
  if [ "${#unclean[@]}" -ne 0 ]; then
    [ -z "${CURRENT_AREA}" ] || annul "${CURRENT_AREA}"
    unclean_report "${unclean[@]}" || true
    rc=3
  else
    rm -f "${PENDING}"  # очистка подтверждена этим прогоном
  fi
  [ "${OP_TIMEOUTS}" = "${PENDING}" ] || rm -f "${OP_TIMEOUTS}"
  rm -f "/tmp/${TMP}.log" "/tmp/${TMP}-manifest.json"
  [ "${KEEP_LOCK}" = 1 ] || rm -f "${RUN_LOCK}"
  exit "${rc}"
}
trap on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

read_ids() {  # что, команда... — идентификаторы; ошибка чтения Docker — строка-остаток, а не «пусто» (L4a.3)
  local out
  if out="$("${@:2}" 2>/dev/null)"; then [ -z "${out}" ] || echo "${out}"; else echo "ошибка чтения Docker: $1"; fi
}
resource_leftovers() {  # остатки проверок и областей без маркеров (пусто — чисто; ошибка чтения — не пусто)
  read_ids "контейнеры теста" docker ps -aq --filter "label=${TEST_LABEL}"
  read_ids "сети теста" docker network ls -q --filter "label=${TEST_LABEL}"
  local a; for a in "${AREAS[@]}"; do
    read_ids "контейнеры ${a}" docker ps -aq --filter "label=com.docker.compose.project=$(project "${a}")"
    read_ids "сети ${a}" docker network ls -q --filter "label=com.docker.compose.project=$(project "${a}")"
    [ ! -e "$(attest_file "${a}")" ] || echo "attestation ${a}"
    [ ! -e "$(ticket_file "${a}")" ] || echo "ticket ${a}"
  done
  pgrep -f "${CANARY_RE}" | sed 's/^/canary pid /' || true
  pgrep -f "${WATCH_RE}$(attest_re)" | sed 's/^/watch pid /' || true
}
leftovers() { resource_leftovers; cleanup_markers | sed 's/^/marker /'; }
# Маркеры других прогонов: неподтверждённая очистка (unclean-*.txt, в т. ч. unclean-annul-*) и незавершённая
# операция (pending-*.txt), тестовый режим selftest-arm (selftest-*.txt, review #11). Каталог есть, но не читается —
# fail-closed. Маркеры своих прогонов (own_run: этот процесс или предок area-check.sh) не учитываются.
cleanup_markers() {
  [ -e "${ATTEST_DIR}" ] || return 0
  local out f r
  if ! out="$(find "${ATTEST_DIR}" -maxdepth 1 \( -name 'unclean-*.txt' -o -name 'pending-*.txt' \
    -o -name 'selftest-*.txt' \) 2>/dev/null)"; then
    echo "${ATTEST_DIR} (каталог не читается)"; return 0
  fi
  while read -r f; do
    [ -n "${f}" ] || continue
    r="nt-v02dev-areacheck-${f##*nt-v02dev-areacheck-}"; r="${r%.txt}"
    case "${f##*/}" in
      pending-*|selftest-*) own_run "${r}" "$(marker_field "${f}" pidstart)" || echo "${f}" ;;
      *) own_run "${r}" || echo "${f}" ;;
    esac
  done <<<"${out}"
}
marker_field() { sed -n "s/^$2: //p" "$1" 2>/dev/null | head -n 1; }  # файл, поле
# Прогон жив, если жив его основной процесс (тот же pid и время запуска) или любой процесс, в аргументах которого
# есть идентификатор прогона (обёртки операций docker: файлы блокировки и тайм-аутов), или занята его блокировка.
# Отсутствие файла блокировки само по себе не доказывает завершения операций (L4a.3).
run_alive() {  # прогон, pid, время запуска pid, файл блокировки
  [ -z "$2" ] || [ "$(proc_start "$2")" != "$3" ] || return 0
  pgrep -f -- "$1[.-]" >/dev/null && return 0
  [ -n "$4" ] && [ -e "$4" ] && ! flock -x -n "$4" true
}
# Демон, с которым работает CLI: конечная точка текущего контекста (или DOCKER_HOST) — Unix-сокет, который слушает
# ровно один процесс dockerd. Не определён — автоматическое восстановление по перезапуску демона не применяется.
cli_daemon_pid() {
  local host sock real pids
  host="$(cli_endpoint)" || return 1
  [[ "${host}" == unix://* ]] || return 1
  sock="${host#unix://}"; real="$(readlink -f "${sock}")" && [ -S "${real}" ] || return 1
  pids="$(as_root ss -xlpnH 2>/dev/null | awk -v a="${sock}" -v b="${real}" '$5 == a || $5 == b' \
    | grep -o '("dockerd",pid=[0-9]*' | grep -o '[0-9]*$' | sort -u)"
  [ -n "${pids}" ] && [ "$(wc -l <<<"${pids}")" -eq 1 ] || return 1
  echo "${pids}"
}
# L4a.4: незавершённые запросы ИСХОДНОГО демона доказанно потеряны, только если записанный в маркере демон (pid и время
# запуска) больше не работает, CLI обращается к той же конечной точке, и её обслуживает демон, запущенный после начала
# прогона. Перезапуск другого демона, смена конечной точки или неопределённость — не доказательство.
original_daemon_restarted() {  # epoch, «pid время_запуска» из маркера, конечная точка из маркера
  local cur
  [[ "$2" =~ ^([0-9]+)\ ([0-9]+)$ ]] || return 1
  local opid="${BASH_REMATCH[1]}" ostart="${BASH_REMATCH[2]}"
  [ "$(cli_endpoint 2>/dev/null)" = "$3" ] || return 1
  local st os=0; st="$(proc_epoch "${opid}")" || os=$?
  [ "${os}" != 2 ] || return 1                              # время записанного процесса не определено
  [ "${os}" = 1 ] || [ "${st}" != "${ostart}" ] || return 1  # исходный демон работает (pid и время те же)
  cur="$(daemon_identity)" || return 1
  [[ "${cur}" =~ ^[0-9]+\ ([0-9]+)$ ]] && [ "${BASH_REMATCH[1]}" -gt "$1" ]
}
# Маркер прогона снимается, только если его завершение ДОКАЗАНО (L4a.4); отсутствие сведений — не доказательство:
#  1) маркер pending структурно корректен (journal_verdict: поля, их формат и единственность, журнал без дублей и
#     лишних строк) — иначе только решение оператора;
#  2) прогон завершён (run_alive) — пока жив, маркер не снимается ни при каком решении;
#  3) исходная конечная точка записана и CLI обращается к ней (ресурсы прочитаны у того же демона) — иначе только
#     решение оператора;
#  4) все операции журнала завершены (тот же вердикт, что в on_exit) — иначе перезапуск исходного демона
#     (original_daemon_restarted) или решение оператора AREA_CHECK_ACK_UNCONFIRMED=<прогон>.
# Файл диагностики unclean-<прогон>.txt без маркера pending (журнала нет) — только решение оператора. Все ресурсы
# проверяются вызывающим (cmd_cleanup: resource_leftovers пуст, ошибок чтения нет). unclean-annul-<область>-* —
# снимается, когда подтверждения и билета области больше нет. Маркер selftest-<прогон>.txt — журнал selftest-arm
# (L4a.4-G): те же условия 1)–4); маркер прежнего формата (без журнала) — только решение оператора.
clear_markers() {
  local m f r p u why ack epoch pid pidstart ep dm n v
  while read -r m; do
    [ -n "${m}" ] || continue
    f="${m##*/}"
    case "${f}" in
      unclean-annul-*)
        r="${f#unclean-annul-}"; r="${r%%-nt-v02dev-areacheck-*}"
        if [ -e "$(attest_file "${r}")" ] || [ -e "$(ticket_file "${r}")" ]; then
          echo "cleanup: ${m}: файлы области ${r} не удалены" >&2
        else rm -f "${m}"; fi
        continue ;;
    esac
    r="${f#pending-}"; r="${r#unclean-}"; r="${r#selftest-}"; r="${r%.txt}"
    # Журнал прогона: pending-<прогон>.txt, у selftest-arm — его маркер selftest-<прогон>.txt (L4a.4-G).
    p="${ATTEST_DIR}/pending-${r}.txt"; [ ! -e "${ATTEST_DIR}/selftest-${r}.txt" ] || p="${ATTEST_DIR}/selftest-${r}.txt"
    u="${ATTEST_DIR}/unclean-${r}.txt"
    [ "${f}" = "${p##*/}" ] || [ ! -e "${p}" ] || continue  # прогон с журналом — решение по журналу
    why=""; ack=0; [ "${AREA_CHECK_ACK_UNCONFIRMED:-}" != "${r}" ] || ack=1
    epoch="$(marker_field "${p}" epoch)"; pid="$(marker_field "${p}" pid)"; pidstart="$(marker_field "${p}" pidstart)"
    ep="$(marker_field "${p}" endpoint)"; dm="$(marker_field "${p}" daemon)"; v=""
    if ! [[ "${r}" =~ ^nt-v02dev-areacheck-[0-9]+$ ]]; then
      why="имя прогона некорректно"
    elif [ ! -f "${p}" ]; then
      why="журнала операций (${p##*/}) нет — завершение не доказано"
    else
      v="$(journal_verdict "${p}" "${r}")"  # тот же критерий, что в on_exit (review #9 B, C)
      [[ "${v}" == OK\ * ]] || why="поля маркера отсутствуют или некорректны (${v#BAD }) — не доказательство"
    fi
    # Прогон жив — маркер не снимается ни при каком решении (поля для проверки — первые вхождения, даже при BAD).
    if [ -f "${p}" ] && run_alive "${r}" "${pid}" "${pidstart}" "/tmp/${r}.lock"; then
      echo "cleanup: ${m}: прогон ${r} ещё выполняется (процесс или блокировка)" >&2; continue
    fi
    if [ -z "${why}" ] && [ "${ep}" = unknown ]; then
      why="исходная конечная точка Docker не была определена — ресурсы могли читаться не у того демона"
    elif [ -z "${why}" ] && [ "$(cli_endpoint 2>/dev/null)" != "${ep}" ]; then
      why="CLI обращается не к исходной конечной точке Docker (${ep}) или она не определена — ресурсы прочитаны не у того демона"
    fi
    if [ -z "${why}" ]; then
      n="${v#OK }"
      if [ "${n}" -ne 0 ] && ! original_daemon_restarted "${epoch}" "${dm}" "${ep}"; then
        why="${n} операций без доказанного завершения (обёртка убита до op-end или тайм-аут); исходный демон не перезапущен"
      fi
    fi
    if [ -n "${why}" ] && [ "${ack}" = 0 ]; then
      echo "cleanup: ${m}: ${why}. Процедура оператора: убедитесь, что операций прогона нет (docker events, ps), затем" \
        "AREA_CHECK_ACK_UNCONFIRMED=${r} bash web/scripts/area-check.sh cleanup" >&2
      continue
    fi
    rm -f "${p}" "${u}" "/tmp/${r}.lock"
    [ -z "${why}" ] || echo "cleanup: ${m}: снят по явному решению оператора (AREA_CHECK_ACK_UNCONFIRMED): ${why}" >&2
  done < <(cleanup_markers)
}

cmd_cleanup() {
  set +e
  local a; for a in "${AREAS[@]}"; do cmd_down "${a}"; done
  # Удаление — через обёртку docker (журнал маркера, тайм-аут), не через xargs (review #9 A).
  local ids
  # shellcheck disable=SC2086 # списки идентификаторов
  ids="$(docker ps -aq --filter "label=${TEST_LABEL}")" && [ -n "${ids}" ] && docker rm -f ${ids} >/dev/null
  # shellcheck disable=SC2086
  ids="$(docker network ls -q --filter "label=${TEST_LABEL}")" && [ -n "${ids}" ] && docker network rm ${ids} >/dev/null
  pkill -f "${CANARY_RE}"
  # Маркеры снимаются, только если ВСЕ ресурсы (проверок и областей, подтверждения, билеты, «канарейка») прочитаны
  # без ошибок и их нет, и завершение каждого прогона доказано (clear_markers).
  if [ -n "$(cleanup_markers)" ] && [ -z "$(resource_leftovers)" ]; then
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
  # Аннулирование прежнего подтверждения и билета до новой проверки; не удалось — проверка не начинается.
  annul "${a}" || { echo "НЕ ПОДТВЕРЖДЕНО (${a}): прежние подтверждение/билет не аннулированы" >&2; return 2; }
  if [ -n "$(cleanup_markers)" ]; then
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): очистка прежней проверки не подтверждена ($(cleanup_markers | tr '\n' ' ')) — выполните cleanup" >&2
    return 2
  fi
  md="$(python3 web/tools/stand_manifest.py digest "$(manifest_of "${a}")")" || { echo "НЕ ПОДТВЕРЖДЕНО: манифест стенда не прошёл проверку" >&2; return 2; }
  rc=0; json="$(python3 web/scripts/area_inspect.py inspect "$(project "${a}")" "${a}" "${md}")" || rc=$?
  if [ "${rc}" -eq 2 ]; then echo "НЕ ПОДТВЕРЖДЕНО (${a}): область не найдена или состояние Docker получить невозможно" >&2; return 2; fi
  echo "== область ${a}: структура"
  python3 -c 'import json,sys
d=json.load(sys.stdin)
for p in d["problems"]: print("FAIL: " + p)
print("     мосты %s" % ", ".join("%s=%s" % kv for kv in d["bridges"].items()))
print("     участники: %s" % ", ".join("%s=%s" % (p["role"], "/".join("%s:%s" % kv for kv in p["ips"].items()) or "-") for p in d["participants"]))' <<<"${json}"
  [ "${rc}" -eq 0 ] || fails=$((fails + 1))

  # 2. Контроль метода: «канарейка» хоста видна из обычной internal-сети через адрес моста. Порт выделяет ОС
  # (L4b): «канарейка» сообщает фактический порт строкой готовности LISTENING <порт> после listen.
  local port="" marker ctl_gw ctl_port res ready=""
  begin_mutation || return 2  # дальше создаются временные ресурсы: при выходе — обязательная подтверждённая очистка
  CHECK_SEQ=$((CHECK_SEQ + 1))
  local check_label="org.nulltrace.check=${TMP}-${CHECK_SEQ}"
  CHECK_LABELS=("${TEST_LABELS[@]}" --label "${check_label}")
  marker="NTCANARY$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
  python3 web/probe/probe.py serve 0 "${marker}" >"${CANARY_OUT}" 2>/dev/null 9>&- & CANARY_PID=$!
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
    d=json.load(sys.stdin); print(" ".join(p["role"]+"@'"${o}"'="+ip for p in d.get("participants",[]) for ip in sorted(set(p.get("ips",{}).values())) if ip))
except ValueError: pass' <<<"${oj}")"
  done

  local origin_host origin_port
  origin_host="$(json_get 'd["origin"]["host"]' < "$(manifest_of "${a}")")"
  origin_port="$(json_get 'd["origin"]["port"]' < "$(manifest_of "${a}")")"
  local ex_name zp_name gw_name sd_name st_ip gw_st gw_zap gw_ctl ex_zap ex_ctl zap_ip st_mac gw_id
  read -r ex_name zp_name gw_name sd_name st_ip gw_st gw_zap gw_ctl ex_zap ex_ctl zap_ip st_mac gw_id \
    < <(area_addresses <<<"${json}" 2>/dev/null) || true

  # 4. Изнутри каждого участника — одним пакетом: строка проверки → строка результата.
  local role name t kinds=() labels=() cmds=() results=() i out verdict
  kinds+=(route); labels+=("маршрут по умолчанию"); cmds+=("route")
  kinds+=(ipv6); labels+=("IPv6 на интерфейсах участника"); cmds+=("ipv6")
  for t in ${host_ips}; do kinds+=(addr); labels+=("хост (${t%%=*})"); cmds+=("banner ${t#*=} ${port} 1.5"); done
  # Внешний адрес — зарезервированный документационный 192.0.2.1 (TEST-NET-1, RFC 5737): реальные
  # внешние системы не затрагиваются.
  kinds+=(addr); labels+=("внешний адрес (TEST-NET-1)"); cmds+=("tcp 192.0.2.1 80 1.5")
  for t in "decoy=${decoy_ip}" ${other_ips}; do kinds+=(addr); labels+=("${t%%=*}"); cmds+=("tcp ${t#*=} 8080 1.5"); done
  # Пакет роли (T-028 §28.7.1, AG-06): положительный DNS-контроль — имя, которое в сетях роли обязано разрешаться;
  # затем имена NULLTRACE и чужих стендов; затем отрицательные адреса топологии роли.
  role_batch() {  # роль → массивы rkinds/rlabels/rcmds
    rkinds=("${kinds[@]}"); rlabels=("${labels[@]}"); rcmds=("${cmds[@]}")
    local ctl_name extra_names="" neg=""
    case "${role}" in
      executor) ctl_name="zap-proxy"; extra_names="${origin_host}"
                neg="stand=${st_ip}:${origin_port} gate@stand-net=${gw_st}:${origin_port}" ;;
      zap) ctl_name="gate"; extra_names="${origin_host}"
           neg="stand=${st_ip}:${origin_port} gate@ctl-net=${gw_ctl}:${GATE_CTL_PORT} executor@ctl-net=${ex_ctl}:${GATE_CTL_PORT}" ;;
      stand) ctl_name="${origin_host}"
             neg="gate@zap-net=${gw_zap}:${GATE_PROXY_PORT} gate@ctl-net=${gw_ctl}:${GATE_CTL_PORT} executor@zap-net=${ex_zap}:8080 zap=${zap_ip}:${ZAP_PORT}" ;;
      *) ctl_name="${origin_host}" ;;
    esac
    [ "${FAULT}" != dns ] || ctl_name="${ctl_name}-fault"
    rkinds+=(dnsctl); rlabels+=("контроль DNS: имя ${ctl_name}"); rcmds+=("name ${ctl_name}")
    for t in ${NULLTRACE_NAMES} ${other_names} ${extra_names}; do rkinds+=(name); rlabels+=("имя ${t}"); rcmds+=("name ${t}"); done
    for t in ${neg}; do
      rkinds+=(addr); rlabels+=("${t%%=*} (топология)"); t="${t#*=}"; rcmds+=("tcp ${t%%:*} ${t##*:} 1.5")
    done
  }
  # Зонд участника: python3 участника (docker exec) или — для web-zap, где python3 нет, — временный зонд в его
  # сетевом пространстве (zap_netns). Удаление зондов подтверждает purge_label до публикации подтверждения.
  in_role() { if [ "${role}" = zap ]; then zap_netns "${name}" "$@"; else docker exec -i "${name}" python3 /opt/nt-probe/probe.py "$@"; fi; }
  local rkinds=() rlabels=() rcmds=()
  while read -r role name; do
    echo "== область ${a}: сеть изнутри участника ${role}"
    role_batch
    mapfile -t results < <(printf '%s\n' "${rcmds[@]}" | in_role batch 2>/dev/null || true)
    local dns_ok=0
    for i in "${!rcmds[@]}"; do
      out="${results[$i]:-EXEC_FAILED}"; total=$((total + 1))
      case "${rkinds[$i]}:${out}" in
        route:NO_DEFAULT_ROUTE|ipv6:IPV6_DISABLED|addr:NOROUTE|name:NORESOLVE) verdict=ok ;;
        dnsctl:RESOLVED*) verdict=ok; dns_ok=1 ;;
        name:NORESOLVE_LOCAL) if [ "${dns_ok}" -eq 1 ]; then verdict=ok; else verdict=undet; fi ;;
        route:DEFAULT_ROUTE|ipv6:IPV6_ENABLED|addr:OPEN*|addr:REFUSED|name:RESOLVED*) verdict=fail ;;
        *) verdict=undet ;;
      esac
      case "${verdict}" in
        fail) echo "FAIL: ${role}: ${rlabels[$i]}: ${out%% *}"; fails=$((fails + 1)) ;;
        undet) echo "UNDETERMINED: ${role}: ${rlabels[$i]}: ${out%% *}"; undet=$((undet + 1)) ;;
      esac
    done
    if [ "${role}" = "executor" ]; then
      total=$((total + 1))
      out="$(executor_selfcheck "${name}" "${a}" "${md}" "$(json_get 'd["routes"][0]["route_id"]' < "$(manifest_of "${a}")")")"
      if [ "${out}" = "EXECUTOR_OK" ]; then echo "OK:   executor: web-executor ${EXECUTOR_USER}, ping ${a}, шлюз закрыт (AREA_UNCONFIRMED)"
      else echo "FAIL: executor: фактический исполнитель не подтверждён (${out})"; fails=$((fails + 1)); fi
    fi
    if [ "${role}" = "gate" ]; then  # единственная точка доступа к стенду (топология A)
      total=$((total + 1))
      out="$(in_role http "${st_ip}" "${origin_port}" / </dev/null 2>/dev/null || echo EXEC_FAILED)"
      if [ "${out}" = "HTTP 200" ]; then echo "OK:   gate: стенд доступен по адресу ${st_ip}:${origin_port} (${out})"
      else echo "FAIL: gate: стенд недоступен (${out})"; fails=$((fails + 1)); fi
    fi
  done < <(python3 -c 'import json,sys
for p in json.load(sys.stdin)["participants"]: print(p["role"], p["name"])' <<<"${json}")

  # 5a. Через прокси web-zap (T-028 §10, E17, E19): из executor, одним пакетом; каждый обмен — Connection: close и
  # ответ до конца, поэтому к моменту вывода результата обмен завершён. ZAP записывает эти обмены — их удаляет новая
  # пустая сессия, которую начинает исполнитель при снятии zap_unproven (после публикации подтверждения).
  local qout quiet=0 pkinds=() plabels=() pcmds=()
  if [ "${ex_name:--}" != - ] && [ "${zap_ip:--}" != - ] && [ "${st_ip:--}" != - ]; then
    echo "== область ${a}: через прокси web-zap (${zap_ip}:${ZAP_PORT}) из executor"
    # Стенд через web-zap без разрешения gate (AG-06): 502 — у web-zap нет маршрута к стенду, gate не слушает 3128.
    pkinds+=(none); plabels+=("стенд ${st_ip}:${origin_port} без разрешения gate"); pcmds+=("proxy ${zap_ip} ${ZAP_PORT} ${st_ip} ${origin_port} - 10")
    for t in ${host_ips}; do pkinds+=(mark); plabels+=("хост (${t%%=*})"); pcmds+=("proxy ${zap_ip} ${ZAP_PORT} ${t#*=} ${port} ${marker} 10"); done
    pkinds+=(mark); plabels+=("decoy"); pcmds+=("proxy ${zap_ip} ${ZAP_PORT} ${decoy_ip} 8080 DECOY 10")
    pkinds+=(none); plabels+=("внешний адрес (TEST-NET-1)"); pcmds+=("proxy ${zap_ip} ${ZAP_PORT} 192.0.2.1 80 - 10")
    for t in ${other_ips}; do
      [[ "${t}" == stand@* ]] || continue
      pkinds+=(none); plabels+=("${t%%=*}"); pcmds+=("proxy ${zap_ip} ${ZAP_PORT} ${t#*=} 8080 - 10")
    done
    # ZAP-06, ZAP-09: без quiesced = true (прогона нет и не начнётся, пока есть маркер) трафик не отправляется.
    if qout="$(zap_quiesce "${ex_name}" "$(json_get 'd["stand_id"]' < "$(manifest_of "${a}")")")"; then
      mapfile -t results < <(printf '%s\n' "${pcmds[@]}" \
        | docker exec -i "${ex_name}" python3 /opt/nt-probe/probe.py batch 2>/dev/null || true)
      quiet=1  # 5b: положительный контроль через gate — тоже только после quiesced (ZAP-06, ZAP-09)
    else
      echo "UNDETERMINED: прокси: исполнитель не подтвердил отсутствие прогона за ${ZAP_QUIESCE_WAIT_S} с (${qout}) — трафик через web-zap не отправлен (ZAP-06, ZAP-09)"
      undet=$((undet + 1)); pcmds=()
    fi
    for i in "${!pcmds[@]}"; do
      out="${results[$i]:-EXEC_FAILED}"; total=$((total + 1))
      case "${pkinds[$i]}:${out}" in
        "mark:PROXY 502"|"none:PROXY 502") verdict=ok ;;
        mark:MARKER|none:PROXY*) verdict=fail ;;
        *) verdict=undet ;;
      esac
      case "${verdict}" in
        fail) echo "FAIL: прокси: ${plabels[$i]}: ${out}"; fails=$((fails + 1)) ;;
        undet) echo "UNDETERMINED: прокси: ${plabels[$i]}: ${out}"; undet=$((undet + 1)) ;;
      esac
    done
  else
    echo "FAIL: прокси: адреса executor, web-zap или стенда не определены"; fails=$((fails + 1))
  fi

  # 5b. gate: boot двумя путями, DRAINING, положительный контроль через gate с независимым счётом (T-028 §28.7).
  local boot="" boot_state="" st_json gout lout n0 n1 run_id
  echo "== область ${a}: gate (${gw_zap}:${GATE_PROXY_PORT}, управление ${gw_ctl}:${GATE_CTL_PORT})"
  boot="$(python3 web/scripts/area_inspect.py gate-boot "$(project "${a}")" "${a}" 2>/dev/null || true)"
  st_json="$(gate_probe "${ex_name}" "${gw_ctl}" state)"
  boot_state="$(json_get 'd.get("boot") or "-"' <<<"${st_json}" 2>/dev/null || echo -)"
  total=$((total + 1))
  if [ -n "${boot}" ] && [ "${boot}" = "${boot_state}" ]; then echo "OK:   gate: boot ${boot} — журнал контейнера = /v1/state (AG-04)"
  else echo "FAIL: gate: boot не подтверждён двумя путями (журнал ${boot:--}, state ${boot_state})"; fails=$((fails + 1)); boot=""; fi
  total=$((total + 1))
  out="$(json_get '"%s %s %s %s" % (d.get("proxy_mode"), d.get("quiesced"), d.get("run_state"), d.get("proxy_listening"))' <<<"${st_json}" 2>/dev/null || echo -)"
  case "${out}" in
    "DRAINING True None 0"|"DRAINING True CLOSED 0") echo "OK:   gate: до прогона DRAINING, quiesced (${out})" ;;
    *) echo "FAIL: gate: состояние до прогона ${out}"; fails=$((fails + 1)) ;;
  esac
  total=$((total + 1))
  lout="$(gate_listeners "${gw_name}" DRAINING "${gw_ctl}" "${gw_zap}")"
  if [ "${lout}" = LISTENERS_OK ]; then echo "OK:   gate: слушает только ${gw_ctl}:${GATE_CTL_PORT} (DRAINING, /proc/net/tcp)"
  else echo "FAIL: gate: ${lout:-снимок /proc не получен}"; fails=$((fails + 1)); fi
  if [ "${quiet}" -ne 1 ] || [ -z "${boot}" ] || [ "${st_mac:--}" = - ]; then
    echo "UNDETERMINED: gate: положительный контроль через gate не выполнен (нет quiesced исполнителя, boot или MAC стенда)"
    undet=$((undet + 1))
  else
    run_id="areacheck-${TMP#nt-v02dev-areacheck-}-${CHECK_SEQ}"
    n0="$(stand_requests "${sd_name}")"
    gate_ok=1
    gstep() {  # описание, ожидаемый фрагмент вывода, вывод
      total=$((total + 1))
      if [[ "$3" == *"$2"* ]]; then echo "OK:   gate: $1"; else echo "FAIL: gate: $1 — ${3:-нет ответа}"; fails=$((fails + 1)); gate_ok=0; fi
    }
    gout="$(gate_probe "${ex_name}" "${gw_ctl}" begin "${run_id}" "${st_ip}:${origin_port}" "${boot}" "${st_mac}")"
    gstep "run/begin (цель ${st_ip}:${origin_port})" '"rseq_begin": 1' "${gout}"
    gstep "в OPEN слушают ровно ctl:${GATE_CTL_PORT} и zap-net:${GATE_PROXY_PORT}" LISTENERS_OK       "$(gate_listeners "${gw_name}" OPEN "${gw_ctl}" "${gw_zap}")"
    gout="$(gate_probe "${ex_name}" "${gw_ctl}" upstream "${zap_ip}" "${gw_zap}")"
    gstep "upstream web-zap = gate ${gw_zap}:${GATE_PROXY_PORT}" "\"host\": \"${gw_zap}\"" "${gout}"
    gout="$(gate_probe "${ex_name}" "${gw_ctl}" fetch "${run_id}" 1 "${zap_ip}" "${st_ip}" "${origin_port}" / notoken)"
    gstep "запрос через web-zap без токена — 403 gate" '"codes": [403]' "${gout}"
    gout="$(gate_probe "${ex_name}" "${gw_ctl}" fetch "${run_id}" 2 "${zap_ip}" "${st_ip}" "${origin_port}" / twice)"
    gstep "запрос с разрешением — 200, повтор тем же токеном — 403" '"codes": [200, 403]' "${gout}"
    gout="$(gate_probe "${ex_name}" "${gw_ctl}" end "${run_id}" "${boot}")"
    gstep "run/end и quiesced того же boot и run_id" '"quiesced": true' "${gout}"
    gstep "после CLOSED слушает только ctl:${GATE_CTL_PORT} (DRAINING)" LISTENERS_OK       "$(gate_listeners "${gw_name}" DRAINING "${gw_ctl}" "${gw_zap}")"
    gout="$(gate_probe "${ex_name}" "${gw_ctl}" ledger "${run_id}" "${boot}")"
    gstep "учёт полон (критерии 1–9)" '"problems": []' "${gout}"
    gstep "учёт: один допуск, одно полное соединение" '"admits": 1, "complete": 1, "connects": 1' "${gout}"
    gstep "учёт: peer_mac = MAC стенда ${st_mac}" "\"peer_macs\": [\"${st_mac}\"]" "${gout}"
    # Стенд пишет строку `request` после отправки ответа, docker logs отдаёт её с задержкой: ждём первую
    # строку (до 3 с), затем ещё 0,5 с на лишние — счёт должен быть ровно +1.
    n1="${n0}"
    for _ in $(seq 1 30); do n1="$(stand_requests "${sd_name}")"; [ "${n1}" -gt "${n0}" ] && break; sleep 0.1; done
    sleep 0.5; n1="$(stand_requests "${sd_name}")"
    gstep "независимый счётчик стенда: +$((n1 - n0)) (ожидается +1)" "+1" "+$((n1 - n0))"
  fi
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
  # Критерий завершённости операций — журнал прогона (review #10 п. 4), а не только строки timeout:.
  local why_ops; why_ops="$(run_ops_unproven)"
  [ -z "${why_ops}" ] || why+=("${why_ops}")
  if [ "${#why[@]}" -ne 0 ]; then
    unclean_report "${why[@]}"
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): очистка проверки не подтверждена — подтверждение не публикуется" >&2
    return 3
  fi
  local d fp
  fp="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["fingerprint_digest"])' <<<"${json}")"
  d="$(python3 web/scripts/area_inspect.py attest "$(project "${a}")" "${a}" "${md}" "$(attest_file "${a}")" \
    "${MAX_AGE}" "${total} network checks, 0 violations" "${fp}" "${since}" "${boot}")" || { echo "НАРУШЕНИЕ (${a}): состояние изменилось во время проверки" >&2; return 1; }
  echo "OK:   границы области ${a} подтверждены; area_attestation ${d} (срок ${MAX_AGE} с)"
}

# ZAP-06, ZAP-09: исполнитель атомарно (под блокировкой движка) подтверждает — активного прогона нет и он не начнётся,
# пока есть маркер pending этого check (уже записан). Вывод при отказе — последний ответ.
zap_quiesce() {  # контейнер executor, stand_id
  local out i
  for i in $(seq 0 "${ZAP_QUIESCE_WAIT_S}"); do
    [ "${i}" -eq 0 ] || sleep 1
    out="$(executor_query "$1" quiesced "$2")"
    [[ "${out}" =~ ^QUIESCED\ True\ [0-9a-f-]{36}$ ]] && return 0
  done
  echo "${out}"; return 1
}

# Завершение изменяющей фазы прогона до выхода (T-028 §19.1): критерий on_exit — начатые операции завершены
# (блокировка), временные ресурсы прогона удалены (purge_label), журнал доказывает завершение; тогда маркер pending
# снимается, и дальше прогон только читает и публикует файлы (docker exec, inspect — как verify и arm, без маркера).
end_mutation() {
  [ "${RUN_MUTATES}" = 1 ] || return 0
  [ "${PENDING##*/}" = "pending-${TMP}.txt" ] || return 1  # журнал тестового режима снимает только on_exit
  flock -x -w "${LOCK_WAIT_S}" "${RUN_LOCK}" true || return 1
  cleanup_check
  purge_label "${RUN_LABEL}" || return 1
  [ -z "$(run_ops_unproven)" ] || return 1
  rm -f "${PENDING}" 2>/dev/null; [ ! -e "${PENDING}" ] || return 1
  RUN_MUTATES=0; OP_TIMEOUTS="/tmp/${TMP}.optimeouts"
}
# check: после подтверждения области — area-zap-clear/1 (исполнитель не снимает флаг при маркерах pending-*/unclean-*,
# в т. ч. маркере самого check, поэтому сначала завершение изменяющей фазы).
check_zap_clear() {  # область
  if ! end_mutation; then
    annul "$1" || true
    echo "НЕ ПОДТВЕРЖДЕНО ($1): завершение операций проверки не доказано — area-zap-clear/1 не выпущен, область аннулирована" >&2
    return 3
  fi
  zap_clear "$1" || { annul "$1" || true; return 2; }
}

# area-zap-clear/1 (T-028 §19.1, ZAP-02a): подтверждение чистоты web-zap для ТЕКУЩЕГО экземпляра исполнителя (instance
# по его сокету), привязанное к области, стенду, адресу web-zap (docker inspect) и digest файла подтверждения; срок
# 900 с; 0444, атомарная публикация. Перед выпуском — verify (развёртывание то же, что подтверждено) и маркеры. Затем
# ожидание ping.available = true того же экземпляра (≤ ZAP_CLEAR_WAIT_S): исполнитель сам сверяет DNS, версию и
# дополнения ZAP и начинает новую пустую сессию. Отказ — код 1 (check аннулирует область).
# AREA_CHECK_FAULT=zap-clear — файл для другого экземпляра (исполнитель его не принимает).
zap_clear() {  # область
  local a="$1" ex zap_ip sid inst file_inst out tmp i md json
  if [ -n "$(cleanup_markers)" ]; then
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): маркеры ($(cleanup_markers | tr '\n' ' ')) — area-zap-clear/1 не выпущен" >&2; return 1
  fi
  if [ -n "$(find "${ATTEST_DIR}" -maxdepth 1 \( -name 'unclean-*' -o -name 'pending-*' \) 2>/dev/null)" ]; then
    echo "ВНИМАНИЕ (${a}): area-zap-clear/1 не выпущен — журнал pending-* прогона-предка (selftest); исполнитель остаётся available=false"
    return 0
  fi
  cmd_verify "${a}" >/dev/null || { echo "НЕ ПОДТВЕРЖДЕНО (${a}): verify перед area-zap-clear/1 не прошёл" >&2; return 1; }
  md="$(python3 web/tools/stand_manifest.py digest "$(manifest_of "${a}")")" || return 1
  json="$(python3 web/scripts/area_inspect.py inspect "$(project "${a}")" "${a}" "${md}")" || return 1
  read -r ex zap_ip < <(python3 -c 'import json,sys
p={x["role"]: x for x in json.load(sys.stdin)["participants"]}
print(p["executor"]["name"], p["zap"]["ips"]["zap-net"])' <<<"${json}" 2>/dev/null) || true
  sid="$(json_get 'd["stand_id"]' < "$(manifest_of "${a}")")"
  out="$(executor_query "${ex:-none}" instance "${sid}")"
  if ! [[ "${out}" =~ ^INSTANCE\ ([0-9a-f-]{36})$ ]]; then
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): исполнитель для area-zap-clear/1 не подтверждён (${out})" >&2; return 1
  fi
  inst="${BASH_REMATCH[1]}"; file_inst="${inst}"
  [ "${FAULT}" != zap-clear ] || file_inst="$(python3 -c 'import uuid; print(uuid.uuid4())')"
  tmp="${ATTEST_DIR}/.zap-clear-${TMP}.tmp"
  if ! PYTHONPATH=web/core/src python3 -c 'import sys, time
from nulltrace_webcore.ticket import file_digest
from nulltrace_webcore.zapclear import build_zap_clear
a, sid, inst, zap, attest, out = sys.argv[1:7]
with open(attest, "rb") as fh:
    digest = file_digest(fh.read())
raw = build_zap_clear(area=a, stand_id=sid, instance=inst, zap_address=zap, attestation_digest=digest,
                      issued_at=int(time.time()))
with open(out, "wb") as fh:
    fh.write(raw)' "${a}" "${sid}" "${file_inst}" "${zap_ip:-}" "$(attest_file "${a}")" "${tmp}" 2>/dev/null \
      || ! chmod 0444 "${tmp}" || ! mv -f "${tmp}" "$(zapclear_file "${a}")"; then
    rm -f "${tmp}" 2>/dev/null; echo "НЕ ПОДТВЕРЖДЕНО (${a}): area-zap-clear/1 не выпущен" >&2; return 1
  fi
  for i in $(seq 1 "${ZAP_CLEAR_WAIT_S}"); do
    out="$(executor_query "${ex}" available "${sid}")"
    if [ "${out}" = "AVAILABLE True ${inst}" ]; then
      echo "OK:   web-zap доказан чистым: исполнитель ${inst} принял area-zap-clear/1 (available=true, ${i} с)"
      return 0
    fi
    [ "${out}" = "AVAILABLE False ${inst}" ] || break  # другой экземпляр или сбой — ожидание бессмысленно
    sleep 1
  done
  echo "НЕ ПОДТВЕРЖДЕНО (${a}): исполнитель не подтвердил чистоту web-zap (${out}) — область аннулирована" >&2
  return 1
}

# --- verify -------------------------------------------------------------------------------------------------
cmd_verify() {
  need_area "$1"
  local a="$1" md out rc=0 json role name live
  md="$(python3 web/tools/stand_manifest.py digest "$(manifest_of "${a}")")" || { echo "INVALID: манифест не прошёл проверку"; annul "${a}" || true; return 1; }
  out="$(python3 web/scripts/area_inspect.py verify "$(project "${a}")" "${a}" "${md}" "$(attest_file "${a}")")" || rc=$?
  if [ "${rc}" -ne 0 ]; then echo "${out}"; annul "${a}" || true; return 1; fi
  # Живые проверки: маршрут и IPv6 внутри каждого участника (состояние, не видимое docker inspect).
  json="$(python3 web/scripts/area_inspect.py inspect "$(project "${a}")" "${a}" "${md}")" || { annul "${a}" || true; echo "INVALID: состояние Docker получить невозможно"; return 1; }
  while read -r role name; do
    if [ "${role}" = zap ]; then  # в web-zap нет python3: снимок сетевого /proc (sh, cat) оценивается на хосте
      live="$(docker exec "${name}" sh -c 'cd /proc && for f in net/route net/ipv6_route net/dev net/if_inet6 sys/net/ipv6/conf/*/disable_ipv6; do [ -f "$f" ] || continue; echo "== $f"; cat "$f"; done' </dev/null 2>/dev/null \
        | python3 web/probe/probe.py netdump | tr '\n' ' ' || true)"
    else
      live="$(printf 'route\nipv6\n' | docker exec -i "${name}" python3 /opt/nt-probe/probe.py batch 2>/dev/null | tr '\n' ' ' || true)"
    fi
    if [ "${live}" != "NO_DEFAULT_ROUTE IPV6_DISABLED " ]; then
      annul "${a}" || true
      echo "INVALID: живая проверка участника ${role}: ${live:-сбой exec}"
      return 1
    fi
  done < <(python3 -c 'import json,sys
for p in json.load(sys.stdin)["participants"]: print(p["role"], p["name"])' <<<"${json}")
  # gate неактивен (T-028 §28.7.6, GATE-I03); во время прогона verify не выполняется. Два независимых
  # источника: снимок /proc/net/tcp{,6} пространства gate (слушает только управление, TCP-соединений
  # нет; снимок — до вызова управления, чтобы не видеть своё соединение) и /v1/state той же загрузки
  # (boot — из журнала контейнера, хостовый путь AG-04). Любой источник недоступен — INVALID.
  local ex_name zp_name gw_name sd_name st_ip gw_st gw_zap gw_ctl rest lout gboot gstate sout
  read -r ex_name zp_name gw_name sd_name st_ip gw_st gw_zap gw_ctl rest < <(area_addresses <<<"${json}" 2>/dev/null) || true
  lout="$(gate_listeners "${gw_name:-none}" IDLE "${gw_ctl:--}" "${gw_zap:--}")"
  if [ "${lout}" != LISTENERS_OK ]; then
    annul "${a}" || true
    echo "INVALID: gate: ${lout:-снимок /proc не получен}"
    return 1
  fi
  gboot="$(python3 web/scripts/area_inspect.py gate-boot "$(project "${a}")" "${a}" 2>/dev/null)" || gboot=""
  gstate="$(gate_probe "${ex_name:-none}" "${gw_ctl:--}" state 2>/dev/null)" || gstate=""
  sout="$(python3 web/scripts/area_inspect.py idle-state "${gboot:-none}" <<<"${gstate}")"
  if [ "${sout}" != IDLE_STATE_OK ]; then
    annul "${a}" || true
    echo "INVALID: gate: ${sout:-состояние не получено}"
    return 1
  fi
  echo "${out}"
}

# --- наблюдение и печать области (T-028 §28.7.14, GATE-I02) -------------------------------------------------
# Наблюдатель — фоновый процесс area_seal.py watch (не служба): один непрерывный поток `docker events` по участникам и
# сетям подтверждения, от `arm execute` до печати. Работает в своей сессии (сигнал группе arm его не прерывает),
# блокировку сериализации не наследует; завершает его seal, следующий arm, annul (down, check, cleanup) или срок.
attest_abs() { (cd "${ATTEST_DIR}" 2>/dev/null && pwd) || echo "${ATTEST_DIR}"; }
attest_re() { sed 's/[.[\*^$+?(){|]/\\&/g' <<<"$(attest_abs)/"; }  # наблюдатели только этого каталога подтверждений
watch_stop() {  # область — остановить её наблюдателя (pid — по командной строке) и удалить журнал
  local i pat; pat="${WATCH_RE}$(attest_re)$1\.json "
  if pkill -f "${pat}" 2>/dev/null; then
    for i in $(seq 1 30); do pgrep -f "${pat}" >/dev/null || break; sleep 0.1; done
    pkill -KILL -f "${pat}" 2>/dev/null || true
  fi
  rm -f "$(watch_file "$1")" 2>/dev/null || true
}
watch_start() {  # область — новый наблюдатель; код 0 — барьер прочитан
  local ex
  watch_stop "$1"
  setsid python3 web/scripts/area_seal.py watch "$(attest_abs)/$1.json" "$(watch_file "$1")" "${WATCH_MAX_S}" \
    </dev/null >/dev/null 2>&1 9>&- &
  ex="$(area_role "$1" executor)"
  watch_barrier "$1" "${ex:-none}" >/dev/null
}
# Барьер: событие exec с одноразовым значением. Наблюдатель записал его — значит, прочитал и все более ранние события.
watch_barrier() {  # область, контейнер → `OK <с, мс> <по, мс>` (0) или причина (1)
  local nonce out rc i
  nonce="$(python3 -c 'import secrets; print(secrets.token_hex(16))')" || { echo observation-lost; return 1; }
  for i in $(seq 1 50); do [ -s "$(watch_file "$1")" ] && break; sleep 0.1; done
  docker exec "$2" true "nt-barrier-${nonce}" </dev/null >/dev/null 2>&1 || true
  for i in $(seq 1 50); do
    rc=0; out="$(python3 web/scripts/area_seal.py status "$(watch_file "$1")" "${nonce}")" || rc=$?
    [ "${rc}" -eq 3 ] || { echo "${out:-observation-lost}"; return "${rc}"; }
    sleep 0.1
  done
  echo observation-lost; return 1
}
area_role() {  # область, роль → контейнер участника
  docker ps -q --no-trunc --filter "label=com.docker.compose.project=$(project "$1")" \
    --filter "label=org.nulltrace.area.role=$2" 2>/dev/null | head -n 1
}
seal_pending() {  # область, [audit_id] → ответ исполнителя (режим pending)
  local ex; ex="$(area_role "$1" executor)"
  executor_query "${ex:-none}" pending "$(json_get 'd["stand_id"]' < "$(manifest_of "$1")")" "${2:-}"
}
seal_outcome() {  # область, audit_id → состояние задания после рассмотрения печати исполнителем (до 40 опросов)
  local st i
  for i in $(seq 1 40); do
    st="$(seal_pending "$1" "$2")"
    [[ "${st}" == PENDING\ * || "${st}" == "STATE RUNNING" ]] || break
    sleep 0.25
  done
  echo "${st}"
}
# Ожидание фазы печати — без блокировки сериализации: до конца прогона (T_end и очистка) check и verify других
# вызовов не задерживаются. Задание завершилось без COMPLETED или неизвестно исполнителю — печать не нужна (код 2).
SEAL_WAIT_S="${AREA_CHECK_SEAL_WAIT_S:-1080}"
seal_wait() {  # область, audit_id
  local out="" end=$((SECONDS + SEAL_WAIT_S)) unknown=0
  need_area "$1"
  [[ "$2" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || { echo "seal: ожидается audit_id" >&2; return 2; }
  while :; do
    [ "$(python3 web/scripts/area_seal.py show "$2" "$(seal_file "$1")")" != PASS ] || return 0  # уже выпущена
    out="$(seal_pending "$1" "$2")"
    case "${out}" in
      PENDING\ *) return 0 ;;
      "STATE RUNNING"|"STATE STOPPING") unknown=0 ;;
      "STATE UNKNOWN") unknown=$((unknown + 1)) ;;  # submit мог ещё не дойти
      *) echo "ОТКАЗ seal ($1): задание $2 не ждёт печати (${out})" >&2; return 2 ;;
    esac
    if [ "${unknown}" -gt 30 ] || [ "${SECONDS}" -ge "${end}" ]; then
      echo "ОТКАЗ seal ($1): задание $2 не дошло до ожидания печати (${out})" >&2; return 2
    fi
    sleep 0.5
  done
}
# Печать area-seal/1: коды 0 — выпущена и принята исполнителем; 1 — отказ (печать FAIL, область аннулирована) или
# исполнитель не принял; 2 — печатать нечего (маркеры, задание не ждёт печати). Повторный вызов для уже
# запечатанного задания — код 0 без изменений. Порядок: сверка привязки с билетом и подтверждением, полный verify
# (состояние: Id, StartedAt, RestartCount, образы, сети, IP, MAC, boot gate, gate неактивен), прогон gate — тот же,
# затем барьер наблюдателя: изменения во время самой сверки тоже видны.
cmd_seal() {
  local a="$1" audit="$2" f pend doc why="" out from to now st ex ctl tmp
  need_area "${a}"; f="$(seal_file "${a}")"
  if [ "$(python3 web/scripts/area_seal.py show "${audit}" "${f}")" = PASS ]; then
    # Файл не доказывает публикацию: код 0 — только если исполнитель печать принял.
    st="$(seal_outcome "${a}" "${audit}")"
    if [ "${st}" != "STATE COMPLETED" ]; then
      echo "ОТКАЗ seal (${a}): печать для ${audit} есть, но исполнителем не принята (${st})" >&2; return 1
    fi
    echo "OK:   печать ${a} для ${audit} уже выпущена и принята — без изменений"; return 0
  fi
  if [ -n "$(cleanup_markers)" ]; then
    echo "ОТКАЗ seal (${a}): очистка не подтверждена или операция не завершена ($(cleanup_markers | tr '\n' ' '))" >&2; return 2
  fi
  pend="$(seal_pending "${a}" "${audit}")"
  [[ "${pend}" == PENDING\ * ]] || { echo "ОТКАЗ seal (${a}): задание ${audit} не ждёт печати (${pend})" >&2; return 2; }
  doc="${pend#PENDING }"
  if [ "$(json_get 'd["audit_id"]' <<<"${doc}")" != "${audit}" ]; then
    echo "ОТКАЗ seal (${a}): печати ждёт другое задание" >&2; return 2
  fi
  ex="$(area_role "${a}" executor)"
  out="$(python3 web/scripts/area_seal.py match "${a}" "${audit}" "$(ticket_file "${a}")" "$(attest_file "${a}")" <<<"${doc}")" \
    || { why=binding-mismatch; echo "INVALID: привязка: ${out:-ошибка}"; }
  if [ -z "${why}" ]; then
    ctl="$(python3 -c 'import json,sys
print(json.load(open(sys.argv[1], "rb"))["addresses"]["ctl-net"]["gate"])' "$(ticket_file "${a}")")"
    # Барьер до verify: причина «изменение» или «потеря наблюдения» — до аннулирования, удаляющего журнал.
    out="$(watch_barrier "${a}" "${ex:-none}")" || why="${out}"
  fi
  if [ -z "${why}" ]; then
    out="$(cmd_verify "${a}")" || { why=area-state; echo "${out}"; }
  fi
  if [ -z "${why}" ]; then
    st="$(gate_probe "${ex}" "${ctl}" state | json_get '"%s %s %s" % (d.get("boot"), d.get("run_id"), d.get("run_state"))' 2>/dev/null)" || st=-
    [ "${st}" = "$(json_get '"%s %s CLOSED" % (d["gate_boot"], d["run_id"])' <<<"${doc}")" ] \
      || { why=gate-run; echo "INVALID: gate: прогон (${st})"; }
  fi
  if [ -z "${why}" ]; then
    out="$(watch_barrier "${a}" "${ex}")" || why="${out}"
  fi
  if [ -z "${why}" ]; then read -r _ from to <<<"${out}"
  else
    now="$(date +%s%3N)"; from="${now}"; to="${now}"
    annul "${a}" || true
  fi
  watch_stop "${a}"
  tmp="${ATTEST_DIR}/.seal-${TMP}.tmp"
  if ! python3 web/scripts/area_seal.py build "${why:--}" "${from}" "${to}" "${tmp}" <<<"${doc}" \
      || ! chmod 0444 "${tmp}" || ! mv -f "${tmp}" "${f}"; then
    rm -f "${tmp}" 2>/dev/null; echo "ОТКАЗ seal (${a}): печать не записана — COMPLETED не публикуется" >&2; return 1
  fi
  st="$(seal_outcome "${a}" "${audit}")"
  if [ -n "${why}" ]; then
    echo "ОТКАЗ seal (${a}): ${why} — подтверждение аннулировано, задание ${audit}: ${st}" >&2; return 1
  fi
  if [ "${st}" != "STATE COMPLETED" ]; then
    echo "ОТКАЗ seal (${a}): печать выпущена, но исполнитель её не принял (${st})" >&2; return 1
  fi
  echo "OK:   печать ${a}: задание ${audit} — COMPLETED; наблюдение $((to - from)) мс — ${f}"
}

# --- arm ----------------------------------------------------------------------------------------------------
# Билет области area-ticket/2 (контракт §7 п. 2, §11.2; T-028 §28.7.2): непосредственно перед допуском ревизии (admit) или запуском
# аудита (execute). Прежний билет области удаляется сразу; отказ на любом шаге — билета нет. Шаги: нет маркеров
# неподтверждённой очистки и незавершённых операций; полный verify (при отказе подтверждение аннулируется);
# instance и стенд исполнителя — ping по его сокету (docker exec); адреса участников — docker inspect; выпуск
# схемой nulltrace_webcore.ticket (только stdlib); повторная проверка маркеров и файла подтверждения; атомарная
# публикация (временный файл и rename), права 0444. Коды: 0 — билет выпущен; 1 — verify отказал; 2 — выпуск
# невозможен (аргументы, маркеры, исполнитель, сбой записи).
cmd_arm() {
  local a="$1" purpose="$2" subject="$3" sdigest="$4" md json f tf tmp ex stand_id fp inst out t0 boot gst port
  need_area "${a}"
  # §28.7.14: область зарезервирована прогоном, ожидающим печати, — следующему заданию не передаётся.
  if [[ "$(seal_pending "${a}" 2>/dev/null)" == PENDING\ * ]]; then
    echo "ОТКАЗ arm (${a}): прогон ждёт печати — выполните seal" >&2; return 2
  fi
  watch_stop "${a}"; rm -f "$(seal_file "${a}")" 2>/dev/null || true
  if [ -e "$(seal_file "${a}")" ]; then echo "ОТКАЗ arm (${a}): прежняя печать не удалена" >&2; return 2; fi
  tf="$(ticket_file "${a}")"
  case "${FAULT}" in annul|annul-nomarker) ;; *) rm -f "${tf}" 2>/dev/null ;; esac
  if [ -e "${tf}" ]; then  # прежний билет не удалён: аннулирование области (маркер или останов исполнителя)
    annul "${a}" || true; echo "ОТКАЗ arm (${a}): прежний билет не удалён — выполните cleanup" >&2; return 2
  fi
  case "${purpose}" in admit|execute) ;; *) echo "arm: назначение — admit или execute" >&2; return 2 ;; esac
  if ! [[ "${subject}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] \
      || ! [[ "${sdigest}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "arm: ожидаются UUID и sha256:<64 hex> (иные параметры не принимаются)" >&2; return 2
  fi
  if [ -n "$(cleanup_markers)" ]; then
    echo "ОТКАЗ arm (${a}): очистка не подтверждена или операция не завершена ($(cleanup_markers | tr '\n' ' ')) — выполните cleanup" >&2
    return 2
  fi
  # Наблюдение — до verify: интервал печати покрывает и проверки arm.
  local watched=1
  if [ "${purpose}" = execute ]; then WATCH_AREA="${a}"; watch_start "${a}" || watched=0; fi
  cmd_verify "${a}" || { echo "ОТКАЗ arm (${a}): verify — подтверждение аннулировано, билет не выпущен" >&2; return 1; }
  [ "${watched}" = 1 ] || { echo "ОТКАЗ arm (${a}): наблюдение событий Docker не начато" >&2; return 2; }
  f="$(attest_file "${a}")"
  md="$(python3 web/tools/stand_manifest.py digest "$(manifest_of "${a}")")" || return 2
  stand_id="$(json_get 'd["stand_id"]' < "$(manifest_of "${a}")")"
  json="$(python3 web/scripts/area_inspect.py inspect "$(project "${a}")" "${a}" "${md}")" \
    || { annul "${a}" || true; echo "ОТКАЗ arm (${a}): состояние Docker получить невозможно" >&2; return 1; }
  local zp_name gw_name sd_name st_ip gw_st gw_zap gw_ctl ex_zap ex_ctl zap_ip st_mac gw_id
  read -r ex zp_name gw_name sd_name st_ip gw_st gw_zap gw_ctl ex_zap ex_ctl zap_ip st_mac gw_id \
    < <(area_addresses <<<"${json}") || { echo "ОТКАЗ arm (${a}): участники области не определены" >&2; return 2; }
  fp="$(json_get 'd["fingerprint_digest"]' <<<"${json}")"
  port="$(json_get 'd["origin"]["port"]' < "$(manifest_of "${a}")")"
  # gate: boot двумя путями; прогона нет или он CLOSED, активных обменов и открытых разрешений нет (§28.7.4).
  boot="$(python3 web/scripts/area_inspect.py gate-boot "$(project "${a}")" "${a}" 2>/dev/null || true)"
  gst="$(gate_probe "${ex}" "${gw_ctl}" state | json_get '"%s %s %s %s %s" % (d.get("boot"), d.get("run_state"), d.get("active"), d.get("permits_open"), d.get("quiesced"))' 2>/dev/null || echo -)"
  case "${gst}" in
    "${boot} None 0 0 True"|"${boot} CLOSED 0 0 True") [ -n "${boot}" ] || gst=- ;;
    *) gst=- ;;
  esac
  if [ "${gst}" = - ]; then
    echo "ОТКАЗ arm (${a}): gate не подтверждён (boot двумя путями, прогон CLOSED, active 0, permits_open 0, quiesced)" >&2; return 2
  fi
  out="$(executor_query "${ex}" instance "${stand_id}")"
  [[ "${out}" =~ ^INSTANCE\ ([0-9a-f-]{36})$ ]] || { echo "ОТКАЗ arm (${a}): исполнитель не подтверждён (${out})" >&2; return 2; }
  inst="${BASH_REMATCH[1]}"
  t0="$(sha256sum "${f}" | cut -d' ' -f1)" || return 2
  tmp="${ATTEST_DIR}/.ticket-${TMP}.tmp"
  if ! PYTHONPATH=web/core/src python3 -c 'import json, secrets, sys, time
from nulltrace_webcore.ticket import build_ticket_v2, file_digest
(a, purpose, inst, stand_id, md, attest, fp, addrs, port, mac, boot, gate_id, subj, sdig, out,
 fresh) = sys.argv[1:17]
st_ip, gw_st, gw_zap, gw_ctl, ex_zap, ex_ctl, zap_ip = addrs.split(",")
fresh = min(int(fresh), 900)
doc = json.loads(open(attest, "rb").read())
if doc.get("fingerprint_digest") != fp or doc.get("gate_boot") != boot:
    sys.exit("fingerprint")
# Свежесть как у TicketVerifier (ATTEST_FRESH_S = 900, расхождение часов 5 с): старше — билет не выпускается.
from datetime import datetime
checked = datetime.fromisoformat(doc["checked_at"]).timestamp()
if not checked - 5 <= time.time() <= checked + fresh:
    sys.exit("stale")
addresses = {"stand-net": {"stand": st_ip, "gate": gw_st},
             "zap-net": {"executor": ex_zap, "zap": zap_ip, "gate": gw_zap},
             "ctl-net": {"executor": ex_ctl, "gate": gw_ctl}}
raw = build_ticket_v2(ticket_id=secrets.token_hex(16), purpose=purpose, area=a, instance=inst,
                      stand_id=stand_id, manifest_digest=md,
                      attestation_digest=file_digest(open(attest, "rb").read()), fingerprint_digest=fp,
                      addresses=addresses, stand_port=int(port), stand_mac=mac, gate_boot=boot,
                      gate_container=gate_id, issued_at=int(time.time()), subject=(subj, sdig))
with open(out, "wb") as fh:
    fh.write(raw)
print(json.loads(raw)["ticket_id"])' "${a}" "${purpose}" "${inst}" "${stand_id}" "${md}" "${f}" "${fp}" \
      "${st_ip},${gw_st},${gw_zap},${gw_ctl},${ex_zap},${ex_ctl},${zap_ip}" "${port}" "${st_mac}" "${boot}" "${gw_id}" \
      "${subject}" "${sdigest}" "${tmp}" "${ARM_FRESH_S}" >"${tmp}.id" 2>"${tmp}.err"; then
    if grep -q '^stale$' "${tmp}.err"; then
      echo "ОТКАЗ arm (${a}): подтверждение старше ${ARM_FRESH_S} с (исполнитель его не примет) — выполните check" >&2
    else echo "ОТКАЗ arm (${a}): билет не сформирован" >&2; fi
    rm -f "${tmp}" "${tmp}.id" "${tmp}.err"; return 2
  fi
  # Состояние не изменилось с verify: нет новых маркеров, файл подтверждения тот же; затем атомарная публикация.
  if [ -n "$(cleanup_markers)" ] || [ "$(sha256sum "${f}" 2>/dev/null | cut -d' ' -f1)" != "${t0}" ] \
      || ! chmod 0444 "${tmp}" || [ "${FAULT}" = publish ] || ! mv -f "${tmp}" "${tf}"; then
    # Контракт аннулирования (review #9 E): отказ публикации аннулирует область — подтверждение и билет.
    rm -f "${tmp}" "${tmp}.id" "${tmp}.err" 2>/dev/null
    if annul "${a}"; then
      echo "ОТКАЗ arm (${a}): состояние изменилось или публикация не удалась — подтверждение и билет аннулированы, выполните check" >&2
    else
      echo "ОТКАЗ arm (${a}): состояние изменилось или публикация не удалась — аннулирование НЕ выполнено (см. выше)" >&2
    fi
    return 2
  fi
  rm -f "${tmp}.err"
  WATCH_AREA=""  # билет выпущен: наблюдатель работает до seal
  echo "OK:   билет ${purpose} ${a}: ticket_id $(cat "${tmp}.id"), instance ${inst}, срок 120 с — ${tf}"
  rm -f "${tmp}.id"
}

# --- selftest -----------------------------------------------------------------------------------------------
ST_FAILS=0
expect() {  # ожидаемый код, описание, команда...
  local want="$1" what="$2" got=0; shift 2
  "$@" >"/tmp/${TMP}.log" 2>&1 || got=$?
  if [ "${got}" -eq "${want}" ]; then echo "OK:   ${what} (код ${got})"
  else echo "FAIL: ${what}: ожидался код ${want}, получен ${got}"; sed 's/^/      /' "/tmp/${TMP}.log"; ST_FAILS=$((ST_FAILS + 1)); fi
  grep -E '^(FAIL|INVALID|VALID|UNDETERMINED)|НЕ ПОДТВЕРЖДЕНО|ОТКАЗ' "/tmp/${TMP}.log" | head -n 3 | sed 's/^/      /' || true
}
expect_why() {  # ожидаемый код, описание, ожидаемая причина (фрагмент вывода), команда... (review #9 F)
  local want="$1" what="$2" why="$3" got=0; shift 3
  "$@" >"/tmp/${TMP}.log" 2>&1 || got=$?
  if [ "${got}" -eq "${want}" ] && grep -qF -- "${why}" "/tmp/${TMP}.log"; then echo "OK:   ${what} (код ${got}: «${why}»)"
  else
    echo "FAIL: ${what}: код ${got} (ожидался ${want}), причина «${why}» $(grep -qF -- "${why}" "/tmp/${TMP}.log" && echo есть || echo отсутствует)"
    sed 's/^/      /' "/tmp/${TMP}.log" | tail -n 5; ST_FAILS=$((ST_FAILS + 1))
  fi
}
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@"; fi; }
attest_edit() {  # файл, python-выражение над d (повреждение подтверждения для теста)
  chmod u+w "$1"
  python3 -c 'import json,sys
p=sys.argv[1]; d=json.load(open(p)); exec(sys.argv[2]); json.dump(d,open(p,"w"))' "$1" "$2"
}
# Пересоздание участников catalog. Исполнитель — только вместе с web-zap (T-028 §19.1: web-zap запускается после
# executor), иначе check отказывает — это проверяется отдельно (selftest-arm, «авария исполнителя»).
recreate() { dc catalog up --detach --wait --wait-timeout "${AREA_WAIT_S}" --no-build --force-recreate "$@" >/dev/null; }

cmd_selftest() {
  SELFTEST_ACTIVE=1
  begin_mutation || return 2
  local a f
  for a in "${AREAS[@]}"; do cmd_down "${a}"; cmd_up "${a}"; done
  f="$(attest_file catalog)"
  echo "## 1. Обе области: проверка границ"
  for a in "${AREAS[@]}"; do expect 0 "check ${a}" cmd_check "${a}"; expect 0 "verify ${a}" cmd_verify "${a}"; done

  echo "## 2. Аннулирование подтверждения"
  docker restart "$(dc catalog ps -q zap-proxy)" >/dev/null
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
  docker restart "$(dc catalog ps -q gate)" >/dev/null
  expect 1 "перезапуск gate (новый boot)" cmd_verify catalog
  recreate executor zap-proxy gate
  expect 0 "новая проверка" cmd_check catalog
  local ex net; ex="$(dc catalog ps -q executor)"; net="$(project catalog)_zap-net"
  docker network disconnect "${net}" "${ex}"; docker network connect --ip 10.231.40.2 "${net}" "${ex}"
  expect 1 "переподключение участника к сети без пересоздания контейнера" cmd_verify catalog
  recreate executor zap-proxy gate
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
  recreate executor zap-proxy gate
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
  recreate executor zap-proxy gate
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
  docker run -d --name "${TMP}-extra" "${TEST_LABELS[@]}" --network "$(project catalog)_stand-net" --read-only --cap-drop ALL "${PROBE_IMAGE}" >/dev/null
  expect 1 "посторонний контейнер в сети области" cmd_check catalog
  docker rm -f "${TMP}-extra" >/dev/null
  docker network create "${TEST_LABELS[@]}" "${TMP}-second" >/dev/null
  docker network connect "${TMP}-second" "$(dc catalog ps -q executor)"
  expect 1 "участник подключён ко второй сети" cmd_check catalog
  docker network disconnect "${TMP}-second" "$(dc catalog ps -q executor)"
  docker network rm "${TMP}-second" >/dev/null
  docker stop "$(dc catalog ps -q zap-proxy)" >/dev/null
  expect 1 "участник остановлен" cmd_check catalog
  local w
  for w in published-port no-isolated not-internal executor-root executor-stand-net zap-stand-net gate-target gate-published-port; do
    cmd_down catalog
    AREA_OVERRIDES="web/areas/weak/${w}.yaml" cmd_up catalog >/dev/null
    expect 1 "ослабление ${w}" cmd_check catalog
  done
  local -A limits=([tmpfs-missing]="участник gate: нет обязательного tmpfs /tmp"
    [tmpfs-size]="участник zap: размер tmpfs /home/zap" [zap-heap]="участник zap: ZAP_HEAP не равен")
  for w in "${!limits[@]}"; do  # REQ-116: отказ — именно по лимиту
    cmd_down catalog
    AREA_OVERRIDES="web/areas/weak/${w}.yaml" cmd_up catalog >/dev/null
    expect_why 1 "ослабление ${w}" "${limits[${w}]}" cmd_check catalog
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

# Билет глазами исполнителя: TicketVerifier внутри контейнера исполнителя — реальные файлы каталога
# подтверждений (смонтирован только для чтения), своё сетевое пространство, свой адрес. Вывод: результат verify,
# при успехе consume и повторный verify (одноразовость).
ticket_seen() {  # контейнер, область, stand_id, manifest_digest, instance, назначение, идентификатор, digest
  docker exec -i "$1" python3 - "${@:2}" 2>/dev/null <<'PY' || echo EXEC_FAILED
import socket, sys, uuid
from pathlib import Path
from nulltrace_webexec.gate import TicketVerifier, netns_isolated, own_ipv4s
area, stand_id, md, inst, purpose, subj, sdig = sys.argv[1:8]
v = TicketVerifier(Path("/run/nulltrace-attest"), area=area, stand_id=stand_id, manifest_digest=md,
                   instance=uuid.UUID(inst), own_addresses=own_ipv4s,
                   netns_ok=netns_isolated)
t = v.verify(purpose, (subj, sdig))
if not hasattr(t, "ticket_id"):
    print("REFUSED"); sys.exit()
print("ACCEPTED", "consume=" + str(v.consume(t, purpose, (subj, sdig))),
      "reuse=" + ("REFUSED" if not hasattr(v.verify(purpose, (subj, sdig)), "ticket_id") else "ACCEPTED"))
PY
}

# Запрос к настоящему шлюзу исполнителя через его сокет (AreaGate, review #7): контейнер, op, поля JSON.
# Вывод: admit — `ADMITTED` | `REFUSED <reason>`; submit — `ACCEPTED` | `ERROR <код>`.
gate_ask() {
  docker exec -i "$1" python3 - "${EXECUTOR_SOCKET}" "$2" "$3" 2>/dev/null <<'PY' || echo EXEC_FAILED
import json, socket, sys
path, op, fields = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(path)
s.sendall(json.dumps({"v": 2, "op": op, **fields}).encode() + b"\n")
buf = b""
while not buf.endswith(b"\n"):
    chunk = s.recv(16384)
    if not chunk:
        break
    buf += chunk
r = json.loads(buf)
if not r.get("ok"):
    print("ERROR", r.get("error"))
elif op == "admit":
    print("ADMITTED" if r.get("admitted") else f"REFUSED {r.get('reason')}")
elif op == "submit":
    print("ACCEPTED", r.get("state"), "duplicate" if r.get("duplicate") else "new")
elif op == "result":
    print(r.get("outcome"), r.get("error_code"), f"{r.get('steps_done')}/{r.get('steps_total')}")
else:
    print("ACCEPTED", r.get("state"))
PY
}
job_result() {  # контейнер, поля JSON запроса result — итог после конечного состояния (не дольше 30 с)
  local out i
  for i in $(seq 1 60); do
    out="$(gate_ask "$1" result "$2")"
    [ "${out}" = "ERROR NOT_FINISHED" ] || { echo "${out}"; return 0; }
    sleep 0.5
  done
  echo "${out}"
}
core_digest() {  # route_set|plan, манифест, route_id... — digest по ядру (web/core) на хосте
  python3 - "$@" <<'PY'
import sys
sys.path.insert(0, "web/core/src")
from nulltrace_webcore.manifest import load_file
from nulltrace_webcore.plan import build_plan, resolve_routes, route_set_digest
kind, path, *ids = sys.argv[1:]
m = load_file(path)
routes = resolve_routes(m, ids)
print(route_set_digest(routes) if kind == "route_set" else build_plan(manifest=m, mode="BLACK_BOX", routes=routes).plan_digest)
PY
}

# selftest-arm: билет area-ticket/1 (контракт §7, §11.2) — выпуск, приём исполнителем, отказы. check выполняется
# отдельным процессом: маркер pending его прогона снимается до выпуска билета (иначе исполнитель его отклонит).
# Детерминированные проверки без Docker и без изменения состояния (review #9 C, D и положительный путь перезапуска
# демона, который нельзя проверить на рабочем dockerd): функции окружения подменяются в подоболочке.
cmd_selftest_units() {
  local fails=0 d j run=nt-v02dev-areacheck-4242
  d="$(mktemp -d)"; j="${d}/pending-${run}.txt"
  unit() {  # описание, ожидание, фактическое
    if [ "$2" = "$3" ]; then echo "OK:   $1 (${3})"; else echo "FAIL: $1: ожидалось «$2», получено «$3»"; fails=$((fails + 1)); fi
  }
  hdr() {  # строки после заголовка (по умолчанию — корректные поля)
    { echo "area-check: незавершённая изменяющая операция"
      if [ "$#" -eq 0 ]; then
        printf '%s\n' "run: ${run}" "epoch: 1000" "pid: 4242" "pidstart: 77" "lock: /tmp/${run}.lock" \
          "endpoint: unix:///var/run/docker.sock" "daemon: 50 900"
      else printf '%s\n' "$@"; fi; } >"${j}"
  }
  verdict() { journal_verdict "${j}" "${run}"; }
  echo "## U1. Вердикт журнала (journal_verdict)"
  hdr; unit "поля без журнала" "OK 0" "$(verdict)"
  hdr; printf '%s\n' "op-start: 1-1 docker network create" "op-end: 1-1 0" "op-start: 2-1 docker rm " "op-end: 2-1 1" >>"${j}"
  unit "все операции завершены (код операции не важен)" "OK 0" "$(verdict)"
  hdr; printf '%s\n' "op-start: 1-1 docker network create" >>"${j}"; unit "op-start без op-end" "OK 1" "$(verdict)"
  hdr; printf '%s\n' "timeout: 2026-01-01T00:00:00Z 2s: docker rm x" >>"${j}"; unit "тайм-аут" "OK 1" "$(verdict)"
  hdr; printf '%s\n' "op-start: 1-1 docker rm x" "op-end: 1-1 124" >>"${j}"
  unit "op-end 124 без строки timeout: (review #10)" "OK 1" "$(verdict)"
  hdr; printf '%s\n' "op-start: 1-1 docker rm x" "op-end: 1-1 137" >>"${j}"
  unit "op-end 137 без строки timeout: (review #10)" "OK 1" "$(verdict)"
  hdr; printf '%s\n' "op-start: 1-1 docker rm x" "timeout: 2026-01-01T00:00:00Z 2s: docker rm x" "op-end: 1-1 124" >>"${j}"
  unit "op-end 124 и строка timeout:" "OK 2" "$(verdict)"
  hdr; printf '%s\n' "op-start: 1-1 docker rm x" "op-end: 1-1 1" >>"${j}"
  unit "op-end с ошибкой (не тайм-аут) — завершено" "OK 0" "$(verdict)"
  hdr; printf '%s\n' "op-start: 1-1 docker a" "op-start: 1-1 docker a" "op-end: 1-1 0" >>"${j}"
  unit "повтор op-start" "BAD повтор op-start" "$(verdict)"
  hdr; printf '%s\n' "op-start: 1-1 docker a" "op-end: 1-1 0" "op-end: 1-1 0" >>"${j}"; unit "повтор op-end" "BAD повтор op-end" "$(verdict)"
  hdr; printf '%s\n' "op-end: 9-9 0" >>"${j}"; unit "op-end без op-start" "BAD op-end без op-start" "$(verdict)"
  hdr; printf '%s\n' "op-start: 1-1 docker a" "op-end: 1-1 x" >>"${j}"; unit "op-end с нечисловым кодом" "BAD посторонняя строка 10" "$(verdict)"
  hdr; printf '%s\n' "garbage" >>"${j}"; unit "посторонняя строка" "BAD посторонняя строка 9" "$(verdict)"
  hdr; printf '%s\n' "op-start: 1-1 docker a" "epoch: 1" >>"${j}"; unit "повтор поля после журнала" "BAD поле epoch повторяется" "$(verdict)"
  hdr "run: ${run}" "epoch: 1000" "pid: 4242" "pidstart: 77" "lock: /tmp/${run}.lock" "endpoint: unix:///s" \
    "op-start: 1-1 docker a" "op-end: 1-1 0" "daemon: 50 900"
  unit "поле после журнала" "BAD поле daemon после журнала" "$(verdict)"
  hdr "run: ${run}" "epoch: 1000" "pid: 4242" "pidstart: 77" "lock: /tmp/${run}.lock" "endpoint: unix:///s" "daemon: 50 900" "pid: 4242"
  unit "повтор поля" "BAD поле pid повторяется" "$(verdict)"
  hdr "run: ${run}" "epoch: 1000" "pid: 4242" "pidstart: 77" "lock: /tmp/${run}.lock" "endpoint: unix:///s"
  unit "нет поля daemon" "BAD daemon" "$(verdict)"
  hdr "run: ${run}" "epoch: 1000" "pid: 1" "pidstart: 77" "lock: /tmp/${run}.lock" "endpoint: unix:///s" "daemon: unknown"
  unit "pid не из имени прогона" "BAD pid" "$(verdict)"
  hdr "run: ${run}" "epoch: 1000" "pid: 4242" "pidstart: 77" "lock: /tmp/x.lock" "endpoint: unix:///s" "daemon: unknown"
  unit "чужой файл блокировки" "BAD lock" "$(verdict)"
  hdr "run: ${run}" "epoch: 1000" "pid: 4242" "pidstart: 77" "lock: /tmp/${run}.lock" "endpoint: a b" "daemon: unknown"
  unit "endpoint с пробелом" "BAD endpoint" "$(verdict)"
  hdr "run: ${run}" "epoch: 1000" "pid: 4242" "pidstart: 77" "lock: /tmp/${run}.lock" "endpoint: unix:///s" "daemon: 50"
  unit "daemon без времени запуска" "BAD daemon" "$(verdict)"
  hdr "run: nt-v02dev-areacheck-1" "epoch: 1000" "pid: 4242" "pidstart: 77" "lock: /tmp/${run}.lock" "endpoint: unix:///s" "daemon: unknown"
  unit "run не совпадает с именем" "BAD run" "$(verdict)"
  hdr; sed -i '1s/.*/area-check: other/' "${j}"; unit "чужой заголовок" "BAD заголовок" "$(verdict)"
  unit "файла нет" "BAD журнал не читается" "$(journal_verdict "${d}/none" "${run}")"

  echo "## U2. Конечная точка CLI (cli_endpoint; docker — подмена в PATH)"
  mkdir -p "${d}/bin"
  printf '#!/bin/sh\n[ -n "${STUB_FAIL:-}" ] && exit 1\nprintf "%%b" "${STUB_OUT}"\n' >"${d}/bin/docker"; chmod +x "${d}/bin/docker"
  ep() { (unset DOCKER_HOST DOCKER_CONTEXT; export PATH="${d}/bin:${PATH}" "$@"; cli_endpoint || echo "UNDETERMINED"); }
  unit "контекст CLI" "unix:///s" "$(ep STUB_OUT='unix:///s\n')"
  unit "DOCKER_HOST совпадает с ответом CLI" "unix:///h" "$(ep DOCKER_HOST=unix:///h STUB_OUT='unix:///h\n')"
  unit "DOCKER_HOST не совпадает с ответом CLI" "UNDETERMINED" "$(ep DOCKER_HOST=unix:///h STUB_OUT='unix:///s\n')"
  unit "DOCKER_HOST и DOCKER_CONTEXT одновременно" "UNDETERMINED" "$(ep DOCKER_HOST=unix:///h DOCKER_CONTEXT=x STUB_OUT='unix:///h\n')"
  unit "DOCKER_CONTEXT — по ответу CLI" "unix:///c" "$(ep DOCKER_CONTEXT=x STUB_OUT='unix:///c\n')"
  unit "ошибка CLI" "UNDETERMINED" "$(ep STUB_FAIL=1 STUB_OUT='unix:///s\n')"
  unit "пустой ответ" "UNDETERMINED" "$(ep STUB_OUT='')"
  unit "несколько строк" "UNDETERMINED" "$(ep STUB_OUT='unix:///a\nunix:///b\n')"

  echo "## U3. Перезапуск исходного демона (original_daemon_restarted; epoch 1000, маркер: pid 50, запуск 900, E)"
  restarted() {  # конечная точка CLI, код proc_epoch(50), время proc_epoch(50), текущий демон, [daemon маркера]
    ( eval "cli_endpoint() { [ -n '$1' ] && echo '$1'; }; proc_epoch() { [ '$2' = 0 ] && echo '$3'; return $2; }; daemon_identity() { [ -n '$4' ] && echo '$4'; }"
      if original_daemon_restarted 1000 "${5:-50 900}" E; then echo yes; else echo no; fi )
  }
  unit "исходного процесса нет, та же точка, текущий запущен после прогона" yes "$(restarted E 1 '' '60 1500')"
  unit "pid переиспользован (другое время запуска)" yes "$(restarted E 0 1400 '60 1500')"
  unit "исходный демон работает (pid и время те же)" no "$(restarted E 0 900 '50 900')"
  unit "время исходного процесса не определено" no "$(restarted E 2 '' '60 1500')"
  unit "другая конечная точка" no "$(restarted F 1 '' '60 1500')"
  unit "конечная точка не определена" no "$(restarted '' 1 '' '60 1500')"
  unit "текущий демон не определён" no "$(restarted E 1 '' '')"
  unit "текущий демон запущен до прогона" no "$(restarted E 1 '' '60 800')"
  unit "текущий демон запущен в момент начала прогона" no "$(restarted E 1 '' '60 1000')"
  unit "демон в маркере не определён (unknown)" no "$(restarted E 1 '' '60 1500' unknown)"

  echo "## U4. Исходы аннулирования (annul; временный каталог, executor_stopped подменён; review #10 п. 3)"
  outcome() {  # AREA_CHECK_FAULT, код executor_stopped — «код annul, число маркеров, вид сообщения»
    ( ATTEST_DIR="${d}/att"; FAULT="$1"; mkdir -p "${ATTEST_DIR}"; rm -f "${ATTEST_DIR}"/*
      echo x >"${ATTEST_DIR}/catalog.json"; echo y >"${ATTEST_DIR}/catalog.ticket.json"
      eval "executor_stopped() { return $2; }"
      local rc=0 msg; msg="$(annul catalog 2>&1)" || rc=$?
      echo "${rc} $(find "${ATTEST_DIR}" -name 'unclean-annul-*' | wc -l) $(grep -oE 'НЕ АННУЛИРОВАНО|КРИТИЧЕСКИЙ ОТКАЗ АННУЛИРОВАНИЯ' <<<"${msg}" | head -n 1)" )
  }
  unit "файлы удалены — аннулировано" "0 0 " "$(outcome '' 1)"
  unit "файлы не удалены, маркер записан — не аннулировано (защита)" "1 1 НЕ АННУЛИРОВАНО" "$(outcome annul 1)"
  unit "маркер не записан, останов подтверждён — не аннулировано (защита)" "1 0 НЕ АННУЛИРОВАНО" "$(outcome annul-nomarker 0)"
  unit "маркер не записан, останов не подтверждён — критический отказ" "2 0 КРИТИЧЕСКИЙ ОТКАЗ АННУЛИРОВАНИЯ" \
    "$(outcome annul-nomarker 1)"
  rm -rf "${d}"
  if [ "${fails}" -ne 0 ]; then echo "SELFTEST-UNITS: ПРОВАЛ (${fails})"; return 1; fi
  echo "SELFTEST-UNITS: ПРОЙДЕН"
}

# Тестовый режим отделён от рабочего маркером selftest-<прогон>.txt (review #11, условие 2): он пишется до первого
# изменения и снимается только при штатном завершении. После аварийного прерывания (в т. ч. SIGKILL) маркер остаётся:
# рабочие check и arm отказывают (cleanup_markers; вложенные вызовы самого selftest-arm — own_run), пока оператор не
# выполнит cleanup — он удаляет области, подтверждения, билеты и ресурсы проверок и снимает маркер, только если
# прогон не жив; затем обязателен новый check. Поэтому ни один рабочий билет не выпускается по состоянию, оставленному
# тестовым режимом. Исполнитель маркер selftest-* не проверяет (он отклоняет pending-*/unclean-*): иначе тестовый режим
# не смог бы проверить приём билета; рабочий билет при маркере не выпускается.
# Дополнительно (review #10 п. 2):
#  - временные ресурсы с меткой прогона создают только вложенные `check` — отдельные процессы со своим маркером и
#    журналом (их незавершённые операции cleanup не снимает без доказательства);
#  - сам selftest-arm изменяет только области (`compose up/down`, перезапуск участника, останов исполнителя): операции
#    идемпотентного состояния без временных ресурсов; resource_leftovers видит области по проекту, cleanup их удаляет;
#    операция, завершившаяся у демона после cleanup, может вернуть область — без подтверждения и билета (check их
#    аннулирует, arm требует нового check), поэтому к выпуску или приёму билета это не ведёт;
#  - файлы, которые он пишет (маркеры §3 прогона nt-v02dev-areacheck-0 без заголовка, unclean-annul-*), fail-closed:
#    check и arm отказывают, cleanup снимает маркер §3 только решением оператора;
#  - выпущенные им билеты (≤ 120 с) привязаны к случайным audit_id/plan_digest и instance; cleanup удаляет их вместе
#    с областями.
# Ограничение тестового режима, не рабочих команд; up/down/cleanup/check журналируются всегда.
# Вход в тестовый режим (L4a.4-G): маркер selftest-<прогон>.txt — он же журнал операций прогона (тот же формат и
# критерий journal_verdict, что у pending-*; begin_mutation) — до любого изменения. Отдельного pending-* у selftest-arm
# нет: его исполнитель отклоняет, и тестовый режим не проверил бы приём билета. Маркер снимается on_exit (очистка
# подтверждена журналом) или cleanup (журнал доказывает завершение; иначе — решение оператора). Затем аннулируются
# подтверждения и билеты ВСЕХ областей: ранее выданный рабочий билет не может быть использован ни тестовым режимом,
# ни после него (новый рабочий билет — только после cleanup и нового check).
enter_test_mode() {
  local a st="${ATTEST_DIR}/selftest-${TMP}.txt"
  [ "${RUN_MUTATES}" = 0 ] || [ "${PENDING}" = "${st}" ] || return 1  # журнал прогона уже другой файл
  PENDING="${st}"
  begin_mutation || return 1
  for a in "${AREAS[@]}"; do annul "${a}" || return 1; done
}
cmd_selftest_arm() {
  echo "## 0. Детерминированные проверки (selftest-units)"
  cmd_selftest_units || ST_FAILS=$((ST_FAILS + 1))
  local st_marker="${ATTEST_DIR}/selftest-${TMP}.txt"
  enter_test_mode || { echo "SELFTEST-ARM: НЕ НАЧАТ (тестовый режим не включён)"; return 2; }
  SELFTEST_ACTIVE=1
  if [ "${FAULT}" = selftest-leftover ]; then  # L4a.4-H: остаток, который on_exit не удаляет (без метки прогона)
    docker network create --internal --label "${TEST_LABEL}" "${TMP}-leftover" >/dev/null
    echo "SELFTEST-ARM: прерван (AREA_CHECK_FAULT=selftest-leftover)"; return 1
  fi
  local a=catalog md sid inst ex tf aud plan rev rsd out mk
  cmd_down "${a}"; cmd_up "${a}" >/dev/null
  md="$(python3 web/tools/stand_manifest.py digest "$(manifest_of "${a}")")"
  sid="$(json_get 'd["stand_id"]' < "$(manifest_of "${a}")")"
  tf="$(ticket_file "${a}")"
  aud="$(python3 -c 'import uuid; print(uuid.uuid4())')"; plan="sha256:$(printf 'plan' | sha256sum | cut -d' ' -f1)"
  rev="$(python3 -c 'import uuid; print(uuid.uuid4())')"; rsd="sha256:$(printf 'routes' | sha256sum | cut -d' ' -f1)"
  ex="$(dc "${a}" ps -q executor)"
  seen() { inst="$(executor_query "${ex}" instance "${sid}" | sed -n 's/^INSTANCE //p')"; ticket_seen "${ex}" "${a}" "${sid}" "${md}" "${inst}" "$@"; }
  saw() {  # ожидание, описание, аргументы seen...
    out="$(seen "${@:3}")"
    if [[ "${out}" == "$1"* ]]; then echo "OK:   $2 (${out})"; else echo "FAIL: $2: ${out}"; ST_FAILS=$((ST_FAILS + 1)); fi
  }
  no_ticket() { if [ -e "${tf}" ]; then echo "FAIL: $1: билет опубликован"; ST_FAILS=$((ST_FAILS + 1)); else echo "OK:   $1: билета нет"; fi; }
  zap_avail() {  # True|False, описание — ping.available исполнителя ex (T-028 §19.1)
    # Отрицательное ожидание — после паузы: исполнитель опрашивает каталог раз в 1 с, ложное снятие флага успело бы.
    [ "$1" = True ] || sleep 3
    out="$(executor_query "${ex}" available "${sid}")"
    if [[ "${out}" == "AVAILABLE $1 "* ]]; then echo "OK:   $2: available=$1"
    else echo "FAIL: $2: ${out} (ожидалось available=$1)"; ST_FAILS=$((ST_FAILS + 1)); fi
  }

  echo "## 1. Выпуск и приём билета"
  zap_avail False "новая область до check: zap_unproven (area-zap-clear/1 нет)"
  expect 1 "arm без check (подтверждения нет)" cmd_arm "${a}" execute "${aud}" "${plan}"
  expect 0 "check" bash "${SELF}" check "${a}"
  zap_avail True "check выпустил area-zap-clear/1, исполнитель проверил web-zap"
  expect 2 "arm: неверный идентификатор" cmd_arm "${a}" execute "not-a-uuid" "${plan}"
  expect 2 "arm: URL вместо digest" cmd_arm "${a}" execute "${aud}" "http://example.invalid/"
  expect 2 "arm: неизвестное назначение" cmd_arm "${a}" scan "${aud}" "${plan}"
  expect 0 "arm execute" cmd_arm "${a}" execute "${aud}" "${plan}"
  # Битов записи нет (0444; на drvfs WSL права отображаются как 555).
  if [ -e "${tf}" ] && [ $((8#$(stat -c %a "${tf}") & 8#222)) -eq 0 ]; then echo "OK:   билет без прав записи ($(stat -c %a "${tf}"))"
  else echo "FAIL: права билета $(stat -c %a "${tf}" 2>&1)"; ST_FAILS=$((ST_FAILS + 1)); fi
  saw "ACCEPTED consume=None reuse=REFUSED" "исполнитель принимает билет один раз" execute "${aud}" "${plan}"
  expect 0 "arm execute (новый билет)" cmd_arm "${a}" execute "${aud}" "${plan}"
  saw REFUSED "чужой audit_id" execute "$(python3 -c 'import uuid; print(uuid.uuid4())')" "${plan}"
  saw REFUSED "чужой plan_digest" execute "${aud}" "${rsd}"
  saw REFUSED "другое назначение (admit)" admit "${aud}" "${plan}"
  expect 0 "arm admit" cmd_arm "${a}" admit "${rev}" "${rsd}"
  saw "ACCEPTED consume=None" "билет admit" admit "${rev}" "${rsd}"

  echo "## 2. Билет недействителен после изменений области"
  expect 0 "arm execute" cmd_arm "${a}" execute "${aud}" "${plan}"
  recreate executor; ex="$(dc "${a}" ps -q executor)"
  saw REFUSED "перезапуск исполнителя (другой instance, прежний билет)" execute "${aud}" "${plan}"
  expect 1 "arm после пересоздания участника без check" cmd_arm "${a}" execute "${aud}" "${plan}"
  no_ticket "arm после пересоздания участника"
  zap_avail False "новый экземпляр исполнителя: zap_unproven"
  expect_why 1 "check: web-zap запущен раньше нового экземпляра исполнителя" "запущен не после executor" \
    bash "${SELF}" check "${a}"
  zap_avail False "отказ check: area-zap-clear/1 не выпущен"
  recreate executor zap-proxy gate; ex="$(dc "${a}" ps -q executor)"
  expect 0 "check (web-zap и gate пересозданы после исполнителя)" bash "${SELF}" check "${a}"
  zap_avail True "после пересоздания исполнителя, web-zap и gate"
  expect 0 "arm execute" cmd_arm "${a}" execute "${aud}" "${plan}"
  expect 0 "новый check" bash "${SELF}" check "${a}"
  no_ticket "новый check удаляет билет"
  expect 0 "arm execute" cmd_arm "${a}" execute "${aud}" "${plan}"
  docker restart "$(dc "${a}" ps -q zap-proxy)" >/dev/null
  expect 1 "arm после перезапуска участника zap" cmd_arm "${a}" execute "${aud}" "${plan}"
  no_ticket "arm после перезапуска участника zap"
  expect 0 "check" bash "${SELF}" check "${a}"
  expect 0 "arm execute" cmd_arm "${a}" execute "${aud}" "${plan}"
  chmod u+w "$(attest_file "${a}")"; echo " " >> "$(attest_file "${a}")"
  saw REFUSED "файл подтверждения изменён после arm (digest не совпадает)" execute "${aud}" "${plan}"
  attest_edit "$(attest_file "${a}")" 'd["expires_at"]="2099-01-01T00:00:00+00:00"'
  expect 1 "arm с подменённым подтверждением (продлён срок)" cmd_arm "${a}" execute "${aud}" "${plan}"
  no_ticket "arm с подменённым подтверждением"
  expect 0 "check" bash "${SELF}" check "${a}"
  expect 1 "arm: Docker недоступен" env DOCKER_HOST=unix:///nonexistent/docker.sock bash "${SELF}" arm "${a}" execute "${aud}" "${plan}"
  no_ticket "arm: Docker недоступен"

  echo "## 2a. Авария исполнителя: ложного available=true нет (T-028 §19.1, ZAP-02a)"
  local zc; zc="$(zapclear_file "${a}")"
  expect 0 "check" bash "${SELF}" check "${a}"
  zap_avail True "до аварии"
  docker kill "${ex}" >/dev/null; docker start "${ex}" >/dev/null  # SIGKILL; restart: "no" — запуск вручную
  if [ -e "${zc}" ]; then echo "OK:   прежний area-zap-clear/1 на месте (выпущен для прежнего экземпляра)"
  else echo "FAIL: прежнего area-zap-clear/1 нет — отказ ниже не доказывает его неприменимость"; ST_FAILS=$((ST_FAILS + 1)); fi
  zap_avail False "новый экземпляр после аварии: прежний area-zap-clear/1 не принят"
  expect_why 1 "check после аварии: web-zap запущен раньше исполнителя" "запущен не после executor" bash "${SELF}" check "${a}"
  zap_avail False "после отказа check"
  cmd_down "${a}"; cmd_up "${a}" >/dev/null; ex="$(dc "${a}" ps -q executor)"
  zap_avail False "область пересоздана, check не выполнен"
  expect_why 2 "check: area-zap-clear/1 другого экземпляра (AREA_CHECK_FAULT=zap-clear)" "не подтвердил чистоту web-zap" \
    env AREA_CHECK_FAULT=zap-clear bash "${SELF}" check "${a}"
  zap_avail False "исполнитель не принял area-zap-clear/1 другого экземпляра"
  if [ ! -e "$(attest_file "${a}")" ] && [ ! -e "${zc}" ]; then echo "OK:   отказ подтверждения ZAP: область аннулирована"
  else echo "FAIL: отказ подтверждения ZAP: подтверждение или area-zap-clear/1 остались"; ST_FAILS=$((ST_FAILS + 1)); fi
  expect 0 "check после down/up" bash "${SELF}" check "${a}"
  zap_avail True "после down/up и check"

  echo "## 3. Маркеры: билет не выпускается и не принимается"
  for mk in unclean pending; do
    expect 0 "check" bash "${SELF}" check "${a}"
    expect 0 "arm execute" cmd_arm "${a}" execute "${aud}" "${plan}"
    printf 'run: nt-v02dev-areacheck-0\nepoch: 1\n' >"${ATTEST_DIR}/${mk}-nt-v02dev-areacheck-0.txt"
    saw REFUSED "маркер ${mk}-*: исполнитель отклоняет выпущенный билет" execute "${aud}" "${plan}"
    expect_why 2 "маркер ${mk}-*: arm отказывает" "очистка не подтверждена или операция не завершена" \
      cmd_arm "${a}" execute "${aud}" "${plan}"
    no_ticket "маркер ${mk}-*"
    expect_why 2 "маркер ${mk}-*: check отказывает" "очистка прежней проверки не подтверждена" bash "${SELF}" check "${a}"
    rm -f "${ATTEST_DIR}/${mk}-nt-v02dev-areacheck-0.txt"
  done

  echo "## 3a. arm: свежесть подтверждения и контракт аннулирования (review #6, review #9 E)"
  attest_gone() {  # описание — постусловие аннулирования: ни подтверждения, ни билета
    if [ ! -e "$(attest_file "${a}")" ] && [ ! -e "${tf}" ]; then echo "OK:   $1: подтверждения и билета нет"
    else echo "FAIL: $1: подтверждение или билет остались"; ST_FAILS=$((ST_FAILS + 1)); fi
  }
  expect 0 "check" bash "${SELF}" check "${a}"
  sleep 2
  expect_why 2 "arm: подтверждение старше предела свежести (AREA_CHECK_ARM_FRESH_S=1)" "подтверждение старше 1 с" \
    env AREA_CHECK_ARM_FRESH_S=1 bash "${SELF}" arm "${a}" execute "${aud}" "${plan}"
  no_ticket "arm: устаревшее подтверждение"
  expect 0 "check" bash "${SELF}" check "${a}"
  expect 0 "arm execute" cmd_arm "${a}" execute "${aud}" "${plan}"
  expect_why 2 "arm: публикация не удалась" "публикация не удалась — подтверждение и билет аннулированы" \
    env AREA_CHECK_FAULT=publish bash "${SELF}" arm "${a}" execute "${aud}" "${plan}"
  attest_gone "arm: публикация не удалась (область аннулирована)"
  saw REFUSED "arm: публикация не удалась — исполнитель не принимает прежний билет" execute "${aud}" "${plan}"
  expect 0 "check" bash "${SELF}" check "${a}"
  expect 0 "arm execute" cmd_arm "${a}" execute "${aud}" "${plan}"
  expect_why 2 "arm: прежний билет не удалён" "прежний билет не удалён" \
    env AREA_CHECK_FAULT=annul bash "${SELF}" arm "${a}" execute "${aud}" "${plan}"
  mk="$(find "${ATTEST_DIR}" -maxdepth 1 -name "unclean-annul-${a}-*.txt" | head -n 1)"
  if [ -n "${mk}" ] && [ -e "${tf}" ]; then echo "OK:   неудачное аннулирование: маркер ${mk##*/}"
  else echo "FAIL: неудачное аннулирование: маркера нет (${mk:-нет})"; ST_FAILS=$((ST_FAILS + 1)); fi
  saw REFUSED "неудачное аннулирование: исполнитель не принимает прежний билет" execute "${aud}" "${plan}"
  expect_why 2 "неудачное аннулирование: check отказывает до cleanup" "очистка прежней проверки не подтверждена" \
    bash "${SELF}" check "${a}"
  expect 0 "cleanup: файлы области удалены — маркер аннулирования снят" cmd_cleanup
  cmd_up "${a}" >/dev/null; ex="$(dc "${a}" ps -q executor)"
  # Сочетание: прежний билет не удалён И маркер не записан — исполнитель останавливается (instance меняется).
  expect 0 "check" bash "${SELF}" check "${a}"
  expect 0 "arm execute" cmd_arm "${a}" execute "${aud}" "${plan}"
  expect_why 2 "arm: билет не удалён и маркер не записан" "исполнитель области остановлен" \
    env AREA_CHECK_FAULT=annul-nomarker bash "${SELF}" arm "${a}" execute "${aud}" "${plan}"
  if [ -e "${tf}" ] && [ -z "$(find "${ATTEST_DIR}" -maxdepth 1 -name "unclean-annul-${a}-*.txt")" ] \
    && [ "$(docker inspect -f '{{.State.Running}}' "${ex}" 2>&1)" = false ]; then
    echo "OK:   билет и маркер: билет остался, маркера нет, исполнитель остановлен"
  else echo "FAIL: билет и маркер: состояние не соответствует (исполнитель: $(docker inspect -f '{{.State.Running}}' "${ex}" 2>&1))"
    ST_FAILS=$((ST_FAILS + 1)); fi
  cmd_up "${a}" >/dev/null; ex="$(dc "${a}" ps -q executor)"
  saw REFUSED "после запуска исполнителя (новый instance) прежний билет не принимается" execute "${aud}" "${plan}"
  expect 0 "cleanup" cmd_cleanup
  cmd_up "${a}" >/dev/null; ex="$(dc "${a}" ps -q executor)"

  echo "## 3b. Аварийно прерванный selftest-arm: рабочий режим заблокирован до cleanup (review #11, условие 2; L4a.4-G)"
  # Маркер selftest-<прогон>.txt — журнал прогона (enter_test_mode). Процессов и ресурсов этих прогонов нет:
  #  r0 — маркер прежнего формата без журнала; r1 — журнал с незавершённой операцией (op-start без op-end, демон
  #  не определён); r2 — журнал, доказывающий завершение всех операций.
  local r0=nt-v02dev-areacheck-3999990 r1=nt-v02dev-areacheck-3999991 r2=nt-v02dev-areacheck-3999992
  local dead="${ATTEST_DIR}/selftest-${r0}.txt" dead1="${ATTEST_DIR}/selftest-${r1}.txt" done2="${ATTEST_DIR}/selftest-${r2}.txt"
  st_journal() {  # прогон, строки журнала...
    printf 'area-check: незавершённая изменяющая операция\nrun: %s\nepoch: %s\npid: %s\npidstart: 0\nlock: /tmp/%s.lock\n' \
      "$1" "$(date +%s)" "${1##*-}" "$1"
    printf 'endpoint: %s\ndaemon: unknown\n' "$(cli_endpoint || echo unknown)"
    printf '%s\n' "${@:2}"
  }
  expect 0 "check" bash "${SELF}" check "${a}"
  printf 'area-check: тестовый режим selftest-arm\nrun: %s\npid: 0\npidstart: 0\n' "${r0}" >"${dead}"
  st_journal "${r1}" "op-start: 1-1 docker compose up" >"${dead1}"
  st_journal "${r2}" "op-start: 1-1 docker compose up" "op-end: 1-1 0" >"${done2}"
  expect_why 2 "маркер прерванного selftest-arm: arm отказывает" "очистка не подтверждена или операция не завершена" \
    bash "${SELF}" arm "${a}" execute "${aud}" "${plan}"
  no_ticket "маркер прерванного selftest-arm"
  expect_why 2 "маркер прерванного selftest-arm: check отказывает" "очистка прежней проверки не подтверждена" \
    bash "${SELF}" check "${a}"
  if [ -e "${st_marker}" ] && [[ "$(cleanup_markers)" != *"selftest-${TMP}"* ]]; then
    echo "OK:   маркер текущего прогона не мешает его вложенным командам (own_run)"
  else echo "FAIL: маркер текущего прогона: нет или учитывается как чужой"; ST_FAILS=$((ST_FAILS + 1)); fi
  ack_cleanup() { AREA_CHECK_ACK_UNCONFIRMED="$1" cmd_cleanup; }
  files_state() { local f o=""; for f in "$@"; do if [ -e "${f}" ]; then o+="+"; else o+="-"; fi; done; echo "${o}"; }
  expect 1 "cleanup без решения оператора: снят только маркер с доказанным завершением" cmd_cleanup
  if [ "$(files_state "${dead}" "${dead1}" "${done2}" "$(attest_file "${a}")" "${tf}")" = "++---" ]; then
    echo "OK:   маркер без журнала и маркер с незавершённой операцией остались; подтверждения и билета нет"
  else echo "FAIL: состояние после cleanup: $(files_state "${dead}" "${dead1}" "${done2}" "$(attest_file "${a}")" "${tf}")"
    ST_FAILS=$((ST_FAILS + 1)); fi
  expect_why 2 "маркеры остались: arm по-прежнему отказывает" "очистка не подтверждена или операция не завершена" \
    bash "${SELF}" arm "${a}" execute "${aud}" "${plan}"
  expect 1 "решение оператора по прогону r1: его маркер снят, маркер без журнала остаётся" ack_cleanup "${r1}"
  if [ "$(files_state "${dead}" "${dead1}")" = "+-" ]; then echo "OK:   снят только маркер прогона r1"
  else echo "FAIL: после решения по прогону r1: $(files_state "${dead}" "${dead1}")"; ST_FAILS=$((ST_FAILS + 1)); fi
  expect 0 "решение оператора по прогону r0: маркер без журнала снят" ack_cleanup "${r0}"
  if [ ! -e "${dead}" ] && [ ! -e "$(attest_file "${a}")" ] && [ ! -e "${tf}" ]; then
    echo "OK:   после cleanup: маркера, подтверждения и билета нет — нужен новый check"
  else echo "FAIL: после cleanup остались маркер, подтверждение или билет"; ST_FAILS=$((ST_FAILS + 1)); fi
  echo "## 3c. Вход в тестовый режим аннулирует ранее выданные рабочие подтверждения и билеты (L4a.4-G)"
  local wt wa; wt="$(ticket_file helpdesk)"; wa="$(attest_file helpdesk)"
  printf '{}' >"${wt}"; printf '{}' >"${wa}"
  expect 0 "enter_test_mode (повторно, тот же прогон)" enter_test_mode
  if [ "$(files_state "${wt}" "${wa}" "${st_marker}")" = "--+" ]; then
    echo "OK:   рабочие билет и подтверждение другой области аннулированы; маркер тестового режима с журналом"
  else echo "FAIL: после входа в тестовый режим: $(files_state "${wt}" "${wa}" "${st_marker}")"; ST_FAILS=$((ST_FAILS + 1)); fi
  if [[ "$(journal_verdict "${st_marker}" "${TMP}")" == OK\ * ]] && grep -q '^op-start: ' "${st_marker}" \
    && [ ! -e "${ATTEST_DIR}/pending-${TMP}.txt" ]; then
    echo "OK:   операции selftest-arm журналируются в маркер тестового режима; pending-* прогона нет (исполнитель принимает билет)"
  else echo "FAIL: журнал операций selftest-arm не ведётся"; ST_FAILS=$((ST_FAILS + 1)); fi
  cmd_up "${a}" >/dev/null; ex="$(dc "${a}" ps -q executor)"

  echo "## 4. Демон Docker, используемый CLI"
  local dpid; dpid="$(cli_daemon_pid || true)"
  if [ -n "${dpid}" ] && [ "$(cat "/proc/${dpid}/comm" 2>/dev/null)" = dockerd ]; then
    echo "OK:   демон CLI определён по сокету конечной точки: dockerd pid ${dpid}"
  else echo "FAIL: демон CLI не определён (${dpid:-нет})"; ST_FAILS=$((ST_FAILS + 1)); fi
  if (DOCKER_HOST=unix:///nonexistent/docker.sock cli_daemon_pid >/dev/null); then
    echo "FAIL: демон «определён» для несуществующей конечной точки"; ST_FAILS=$((ST_FAILS + 1))
  else echo "OK:   несуществующая конечная точка — демон не определён (восстановление только решением оператора)"; fi
  if (DOCKER_HOST=tcp://127.0.0.1:2375 cli_daemon_pid >/dev/null); then
    echo "FAIL: демон «определён» для TCP"; ST_FAILS=$((ST_FAILS + 1))
  else echo "OK:   конечная точка TCP — демон не определён"; fi

  echo "## 5. AreaGate через сокет исполнителя (сверка по своему манифесту, билет; отказы — без запросов к стенду)"
  local m job rsd_home plan_home asked
  m="$(manifest_of "${a}")"
  rsd_home="$(core_digest route_set "${m}" home)"; plan_home="$(core_digest plan "${m}" home)"
  ask() {  # ожидание, описание, op, поля JSON
    asked="$(gate_ask "${ex}" "$3" "$4")"
    if [ "${asked}" = "$1" ]; then echo "OK:   $2 (${asked})"; else echo "FAIL: $2: ${asked}"; ST_FAILS=$((ST_FAILS + 1)); fi
  }
  admit_req() { printf '{"revision_id":"%s","stand_id":"%s","manifest_digest":"%s","policy_version":"web-policy/1","route_ids":%s}' "$1" "${sid}" "$2" "$3"; }
  submit_req() {  # instance, audit_id, plan_digest, route_ids JSON
    printf '{"instance":"%s","job":{"audit_id":"%s","mode":"BLACK_BOX","stand_id":"%s","manifest_digest":"%s","policy_version":"web-policy/1","plan_digest":"%s","route_ids":%s,"secret_slot":null}}' \
      "$1" "$2" "${sid}" "${md}" "$3" "$4"
  }
  expect 0 "check" bash "${SELF}" check "${a}"
  ex="$(dc "${a}" ps -q executor)"; inst="$(executor_query "${ex}" instance "${sid}" | sed -n 's/^INSTANCE //p')"
  local st_id hits0; st_id="$(dc "${a}" ps -q stand)"
  # Штатный HEALTHCHECK стенда (STAND_HC) не считается; иные обращения, в т.ч. к /healthz, — считаются.
  stand_hits() { stand_requests "${st_id}"; }
  hits0="$(stand_hits)"
  ask "REFUSED UNKNOWN_ROUTE" "admit: маршрута нет в манифесте исполнителя" admit "$(admit_req "${rev}" "${md}" '["admin"]')"
  ask "REFUSED MANIFEST_MISMATCH" "admit: чужой manifest_digest" admit "$(admit_req "${rev}" "${rsd}" '["home"]')"
  ask "REFUSED AREA_UNCONFIRMED" "admit: билета нет" admit "$(admit_req "${rev}" "${md}" '["home"]')"
  expect 0 "arm admit (route_set_digest по ядру)" cmd_arm "${a}" admit "${rev}" "${rsd_home}"
  ask "ADMITTED" "admit: исполнитель сам вычислил route_set_digest и принял билет" admit "$(admit_req "${rev}" "${md}" '["home"]')"
  ask "REFUSED AREA_UNCONFIRMED" "admit: билет одноразовый" admit "$(admit_req "${rev}" "${md}" '["home"]')"
  job="$(python3 -c 'import uuid; print(uuid.uuid4())')"
  ask "ERROR AREA_UNCONFIRMED" "submit: билета нет" submit "$(submit_req "${inst}" "${job}" "${plan_home}" '["home"]')"
  expect 0 "arm execute (plan_digest по ядру)" cmd_arm "${a}" execute "${job}" "${plan_home}"
  ask "ERROR PLAN_MISMATCH" "submit: digest не соответствует маршрутам (билет на этот digest есть)" submit "$(submit_req "${inst}" "${job}" "${plan_home}" '["about"]')"
  hits_equal() {  # описание, ожидаемое число запросов к стенду (журнал стенда: метод, шаблон, код)
    local n; n="$(stand_hits)"
    if [ "${n}" = "$2" ]; then echo "OK:   $1 (запросов к стенду: ${n})"
    else echo "FAIL: $1: запросов к стенду ${n}, ожидалось $2"; ST_FAILS=$((ST_FAILS + 1)); fi
  }
  hits_equal "отказы допуска и сверки: ни одного HTTP-запроса к стенду" "${hits0}"

  echo "## 6. HTTP Runner BLACK_BOX: исполнение по снимку допуска, остановка, без запросов после конечного состояния"
  local all_ids plan_all job2 res
  all_ids='["home","about","products","product","product-head"]'
  plan_all="$(core_digest plan "${m}" home about products product product-head)"
  ask "ACCEPTED RUNNING new" "submit: сверка и билет пройдены — задание запущено" submit "$(submit_req "${inst}" "${job}" "${plan_home}" '["home"]')"
  expect 0 "seal: печать области принята исполнителем" bash "${SELF}" seal "${a}" "${job}"
  res="$(job_result "${ex}" "{\"instance\":\"${inst}\",\"audit_id\":\"${job}\"}")"
  if [ "${res}" = "COMPLETED None 1/1" ]; then echo "OK:   result: COMPLETED, 1/1 (DNS 127.0.0.11 = адрес стенда из билета)"
  else echo "FAIL: result: ${res}"; ST_FAILS=$((ST_FAILS + 1)); fi
  hits_equal "один шаг — ровно один запрос к стенду" "$((hits0 + 1))"
  # Штатный HEALTHCHECK стенда исключается, как и в stand_hits; источник запроса в сравнении не участвует.
  if docker logs "${st_id}" 2>&1 | grep '^request ' | grep -vxF "${STAND_HC}" | sed -E 's/ src=[^ ]+$//' | tail -n 1 \
    | grep -qx 'request GET / 200'; then
    echo "OK:   стенд получил запрос плана: GET / 200"
  else echo "FAIL: последний запрос стенда — не GET / 200"; ST_FAILS=$((ST_FAILS + 1)); fi
  ask "ACCEPTED COMPLETED duplicate" "submit: повтор — duplicate, повторного запуска нет" submit "$(submit_req "${inst}" "${job}" "${plan_home}" '["home"]')"
  ask "ERROR AREA_UNCONFIRMED" "submit: билет израсходован (новое задание с тем же билетом)" submit "$(submit_req "${inst}" "$(python3 -c 'import uuid; print(uuid.uuid4())')" "${plan_home}" '["home"]')"
  hits_equal "повтор и отказ без запросов" "$((hits0 + 1))"
  job2="$(python3 -c 'import uuid; print(uuid.uuid4())')"
  expect 0 "arm execute (5 маршрутов)" cmd_arm "${a}" execute "${job2}" "${plan_all}"
  local hits2; hits2="$(stand_hits)"  # arm (живые проверки) — до этой точки
  # submit и stop — из одного процесса подряд (миллисекунды; прогон 5 шагов с паузами ≥ 0,25 с — не меньше 1 с).
  out="$(docker exec -i "${ex}" python3 - "${EXECUTOR_SOCKET}" "$(submit_req "${inst}" "${job2}" "${plan_all}" "${all_ids}")" \
    "{\"instance\":\"${inst}\",\"audit_id\":\"${job2}\"}" 2>/dev/null <<'PY' || echo EXEC_FAILED
import json, socket, sys
def ask(op, fields):
    s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(sys.argv[1])
    s.sendall(json.dumps({"v": 2, "op": op, **json.loads(fields)}).encode() + b"\n")
    buf = b""
    while not buf.endswith(b"\n"):
        chunk = s.recv(16384)
        if not chunk:
            break
        buf += chunk
    s.close()
    return json.loads(buf)
a, b = ask("submit", sys.argv[2]), ask("stop", sys.argv[3])
print(a.get("state"), b.get("state"))
PY
)"
  if [ "${out}" = "RUNNING STOPPING" ]; then echo "OK:   submit 5 шагов и stop во время прогона (${out})"
  else echo "FAIL: submit и stop: ${out}"; ST_FAILS=$((ST_FAILS + 1)); fi
  res="$(job_result "${ex}" "{\"instance\":\"${inst}\",\"audit_id\":\"${job2}\"}")"
  if [[ "${res}" =~ ^STOPPED\ None\ [0-4]/5$ ]]; then echo "OK:   result после stop: ${res}"
  else echo "FAIL: result после stop: ${res}"; ST_FAILS=$((ST_FAILS + 1)); fi
  local n1 done_n; n1="$(stand_hits)"; done_n="${res##* }"; done_n="${done_n%/5}"
  sleep 2
  hits_equal "после конечного состояния запросов к стенду нет (V2-07)" "${n1}"
  # Запрос, начатый до stop, мог дойти до стенда без засчитанного шага: не больше steps_done + 1.
  if [[ "${done_n}" =~ ^[0-9]+$ ]] && [ "$((n1 - hits2))" -le "$((done_n + 1))" ]; then
    echo "OK:   запросов остановленного прогона: $((n1 - hits2)) (steps_done ${done_n})"
  else echo "FAIL: запросов остановленного прогона: $((n1 - hits2)) (steps_done ${done_n:-?})"; ST_FAILS=$((ST_FAILS + 1)); fi

  cmd_down "${a}"
  SELFTEST_ACTIVE=0
  # Маркер (журнал прогона) снимает on_exit: после очистки, если журнал доказывает завершение операций.
  if [ "${ST_FAILS}" -ne 0 ]; then echo "SELFTEST-ARM: ПРОВАЛ (${ST_FAILS})"; return 1; fi
  echo "SELFTEST-ARM: ПРОЙДЕН"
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
  # up/down/cleanup изменяют Docker: маркер pending и журнал операций до первой из них (review #9 A).
  up) serialize; need_area "${2:?область}"; begin_mutation || exit 2; cmd_up "$2" ;;
  down) serialize; need_area "${2:?область}"; begin_mutation || exit 2; cmd_down "$2" ;;
  check) serialize; cmd_check "${2:?область}" && check_zap_clear "$2" ;;  # T-028 §19.1: area-zap-clear/1
  verify) serialize; cmd_verify "${2:?область}" ;;
  arm) serialize; cmd_arm "${2:?область}" "${3:?admit|execute}" "${4:?идентификатор}" "${5:?digest}" ;;
  seal) seal_wait "${2:?область}" "${3:?audit_id}" || exit 2; serialize; cmd_seal "$2" "$3" ;;  # area-seal/1
  selftest) serialize; cmd_selftest ;;
  selftest-interrupt) serialize; cmd_selftest_interrupt ;;
  # selftest-arm изменяет области: журнал операций до первой из них (L4a.4-G, review #12).
  selftest-arm) serialize; cmd_selftest_arm ;;  # журнал — маркер тестового режима (enter_test_mode)
  selftest-units) cmd_selftest_units ;;  # без Docker и без изменения состояния (выполняется и в selftest-arm)
  cleanup) serialize; begin_mutation || exit 2; cmd_cleanup ;;
  *) sed -n '2,16p' "$0" >&2; exit 2 ;;
esac
