#!/usr/bin/env bash
# T-028 checkpoint интегрированной области (GATE-I01…I04, «сквозные проверки»): распространение критических отказов
# через НАСТОЯЩИЙ путь backend → web-executor → web-zap → gate → стенд (стек v02dev в режиме web, область catalog
# с негативным стендом web/areas/negative/catalog.yaml). Запуск на хосте Docker из корня worktree (root: nsenter, tc),
# только после `area-check.sh build`; не параллельно с другими проверками областей:
#   bash web/scripts/gate-e2e-check.sh
# Только синтетические стенды разработки в изолированной области; внешних систем нет. Отказы внедряются средствами
# хоста только в пространства имён контейнеров области (tc netem, bind-mount в /proc gate, отключение сети) и
# удаляются вместе с контейнерами; привилегии контейнеров не меняются, Docker socket исполнителю не передаётся.
#
# Каждое задание запускается через API backend (билет arm execute). Для каждого сценария — строка EVIDENCE:
# итог аудита (backend), итог исполнителя (журнал backend), независимый счёт стенда (журнал стенда: request-begin и
# request, кроме штатного healthcheck; /products — по request-begin), учёт gate (критерии 1–9, допуски, peer_mac) либо причина его
# отсутствия, доказательство очистки (verify области: слушатели, TCP-соединения и состояние gate — GATE-I03).
# gate_probe.py используется только для чтения учёта/состояния и подготовки (заполнение квоты), не вместо задания.
#
# Сценарии:
#   E1 нормальный успешный прогон — исполнитель COMPLETED, стенд +1, учёт полон, verify VALID;
#   E2 замена стенда с тем же IP после arm — ANALYSIS_FAILED (peer_mac ≠ stand_mac билета), verify INVALID;
#   E3 невозможность открыть слушатель 3128 (адрес занят) — ANALYSIS_FAILED, стенд 0, прогон не открыт;
#   E4 исчерпание квоты прогонов gate (runs-limit) — ANALYSIS_FAILED, стенд 0;
#   E5 поздний управляющий ответ (задержка ctl-net gate 1,2 с в каждую сторону > срока вызова 2 с) — ответ после
#      срока не принят: ANALYSIS_FAILED, стенд 0;
#   E6 перезапуск gate между arm и run/begin (GATE-I04) — AREA_CHANGED, новый gate не открыл прогон (DRAINING);
#   E7 verify при установленном TCP-соединении с gate (GATE-I03) — INVALID;
#   E8 недоступность /proc для gate (пустой /proc/net/tcp процесса gate) — прекращение не доказано: Unproven;
#   E9 потеря ctl-net исполнителем во время шага — Unproven;
#   E10 SIGKILL gate во время шага — Unproven.
# После Unproven: исполнитель отказывает в новых заданиях до пересоздания; после пересоздания области и перезапуска
# backend аудит — FAILED/AUDIT_INTERRUPTED (recover_after_restart).
# Коды: 0 — все ожидания выполнены; 1 — провал. Область и стек удаляются при выходе.
set -uo pipefail
cd "$(dirname "$0")/../.."
API="http://127.0.0.1:28000"
AC=(bash web/scripts/area-check.sh)
DC=(bash scripts/v02dev/dc.sh)
NEG=web/areas/negative/catalog.yaml
PROJECT=nulltrace-v02dev-area-catalog
BE=nulltrace-v02dev-backend-1
LABEL="org.nulltrace.test=gate-e2e-check"
FAILS=0
TAG="e2e$$"
TMPD="$(mktemp -d)"

source web/scripts/web-mode-lib.sh

cleanup() {
  [ -n "${GWPID:-}" ] && [ -n "${CTL_IF:-}" ] && nsenter -t "${GWPID}" -n tc qdisc del dev "${CTL_IF}" root >/dev/null 2>&1
  V02DEV_WEB=catalog "${DC[@]}" down --remove-orphans >/dev/null 2>&1
  "${AC[@]}" down catalog >/dev/null 2>&1
  rm -rf "${TMPD}"
}
trap cleanup EXIT

for tool in nsenter tc ip; do command -v "${tool}" >/dev/null || { fail "нет ${tool} на хосте"; exit 1; }; done

checkp() { if [[ "$1" == "$2"* ]]; then ok "$3 (${1})"; else fail "$3: ожидалось «$2…», получено «$1»"; fi; }
role() { docker ps -q --filter "label=org.nulltrace.area=catalog" --filter "label=org.nulltrace.area.role=$1" | head -n 1; }
load() {  # адреса и MAC стенда — из docker inspect (как area_inspect)
  EX="$(role executor)"; GW="$(role gate)"; SD="$(role stand)"
  GW_CTL=10.231.40.35; GW_ZAP=10.231.40.4; ST_IP=10.231.40.18
  ST_MAC="$(docker inspect "${SD}" --format '{{range .NetworkSettings.Networks}}{{.MacAddress}}{{end}}')"
  BOOT="$(gp state | field_of 'd["boot"]')"
}
gp() { docker exec -i -e "GATE_CTL=${GW_CTL}" "$(role executor)" python3 - "$@" <web/scripts/gate_probe.py 2>/dev/null || true; }
field_of() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {"d": d}))' "$1" 2>/dev/null || echo -; }
area_up() {  # NEG_PRODUCTS [NEG_MARKER]
  NEG_PRODUCTS="$1" NEG_MARKER="${2:-}" AREA_OVERRIDES="${NEG}" "${AC[@]}" up catalog >/dev/null 2>&1
}
area_check() { AREA_OVERRIDES="${NEG}" "${AC[@]}" check catalog >/dev/null 2>&1; }
area_verify() { AREA_OVERRIDES="${NEG}" "${AC[@]}" verify catalog 2>&1 | grep -E '^(VALID|INVALID)' | head -n 1; }
# Физические обращения к стенду по его журналу (вкл. начатые и оборванные): request-begin и request, кроме штатного
# healthcheck (STAND_HC, web-mode-lib.sh);
# у /products (медленный ответ) обращение учтено строкой request-begin.
shits() { docker logs "$(role stand)" 2>&1 | grep -E '^(request-begin |request )' | grep -vE '^request [A-Z]+ /products ' \
  | grep -vcxF "${STAND_HC}" || true; }
available() {
  docker exec "${BE}" python -c 'from pathlib import Path; from nulltrace.web.socket_executor import SocketWebExecutor as E
print(E(socket_path=Path("/run/nulltrace-web/executor.sock")).available())' 2>/dev/null || echo error
}
start_audit() {  # маршруты... → id аудита с билетом execute (запуск — отдельно)
  local t a
  t="$(approved_target "$@")" || return 1
  a="$(new_audit "${t}")"; arm_audit "${a}" || return 1
  echo "${a}"
}
ledger_summary() {  # run_id boot → краткая сводка учёта или причина
  local led
  led="$(gp ledger "$1" "$2")"
  if [[ "${led}" == *'"error"'* ]] || [ -z "${led}" ]; then echo "нет (${led:-gate недоступен})"; return; fi
  field_of '"problems=%s admits=%s connects=%s complete=%s statuses=%s peer_macs=%s" % (d["problems"], d["admits"], d["connects"], d["complete"], d["statuses"], d["peer_macs"])' <<<"${led}"
}
evidence() {  # tag аудит счёт_до run_id_gate boot_gate
  FIN="$(wait_done "$2" "${WAIT_S:-60}")"; RES="$(backend_result "$2")"; DELTA=$(( $(shits) - $3 ))
  EXLOG="$(docker logs "$(role executor)" 2>&1 | grep -F "job $2" | sed 's/.*job [^ ]* //' | tr '\n' ';' | cut -c1-300)"
  LED="$(ledger_summary "$4" "$5")"; VER="$(area_verify)"
  echo "EVIDENCE $1: audit=«${FIN}» executor=«${RES:-нет}» stand=+${DELTA} ledger=«${LED}» verify=«${VER}» log=«${EXLOG}»"
}
wait_done() {  # аудит, [предел, с; 60] → «СТАТУС КОД» после выхода из QUEUED и RUNNING
  local i st; for i in $(seq 1 $(( ${2:-60} * 2 ))); do st="$(audit_state "$1")"
    [[ "${st}" == RUNNING* || "${st}" == QUEUED* ]] || { echo "${st}"; return; }; sleep 0.5; done
  echo "TIMEOUT ${st}"
}
gate_run_id() { gp state | field_of 'd["run_id"]'; }
# Помощники сценария держатся до явной остановки (метка NT_E2E_HOLD в командной строке), а не по таймеру:
# под нагрузкой verify может начаться позже, чем истечёт любой фиксированный срок.
unhold() {  # контейнер → SIGKILL всем процессам-помощникам с меткой
  docker exec "$1" python3 -c "import os,signal
m=b'NT_E2E_'+b'HOLD'
for p in filter(str.isdigit, os.listdir('/proc')):
    try:
        if m in open('/proc/%s/cmdline' % p,'rb').read(): os.kill(int(p), signal.SIGKILL)
    except OSError:
        pass" >/dev/null 2>&1 || true
}
recover() {  # после Unproven: пересоздание исполнителя, web-zap и gate; check; перезапуск backend (recover_after_restart)
  docker rm -f "$(role executor)" "$(role zap)" "$(role gate)" >/dev/null 2>&1
  area_up slow "${MARKER}" && area_check || { fail "восстановление области"; return 1; }
  docker restart "${BE}" >/dev/null
  local i; for i in $(seq 1 60); do [ "$(curl -s -o /dev/null -w '%{http_code}' "${API}/health")" = 200 ] && break; sleep 1; done
  load
}
begins() { docker logs "$(role stand)" 2>&1 | grep -c '^request-begin GET /products' || true; }
wait_begin() {  # число начатых /products до запуска → ожидание нового начала обмена (до 15 с)
  local i; for i in $(seq 1 150); do [ "$(begins)" -gt "$1" ] && return 0; sleep 0.1; done
  return 1
}

echo "## 0. Область catalog (негативный стенд: /products через 4 с) и стек v02dev в режиме web"
MARKER="${TAG}-a"
"${AC[@]}" build >/dev/null || { fail "сборка образов областей"; exit 1; }
area_up slow "${MARKER}" && area_check || { fail "область catalog не подтверждена"; exit 1; }
V02DEV_WEB=catalog "${DC[@]}" up --build --detach --wait >/dev/null 2>&1 || { fail "стек v02dev в режиме web"; exit 1; }
load
check "$(available)" True "backend: исполнитель области доступен по UDS"
echo "     gate ${GW_ZAP}:3128 / ${GW_CTL}:3129, стенд ${ST_IP} (${ST_MAC}), boot ${BOOT}"

echo "## E1. Нормальный успешный прогон"
A="$(start_audit home)" || fail "arm (E1)"; h0="$(shits)"
call POST "/v1/audits/${A}/start" >/dev/null
sealed_ok "${A}"
FIN="$(wait_done "${A}")"; rid="$(gate_run_id)"
WAIT_S=1 evidence E1 "${A}" "${h0}" "${rid}" "${BOOT}"
check "${RES}" "COMPLETED/None 1/1" "E1 исполнитель: COMPLETED"
check "${FIN}" "FAILED EXECUTOR_ERROR" "E1 аудит: итог до T-029 (снимок не сохраняется, ред. 4 §8.6)"
check "${DELTA}" 1 "E1 стенд: ровно одно обращение"
check "${LED}" "problems=[] admits=1 connects=1 complete=1 statuses=[200] peer_macs=['${ST_MAC}']" "E1 учёт полон, peer_mac = MAC стенда"
check "${VER%%:*}" VALID "E1 очистка: verify (gate неактивен, соединений нет)"
check "$(available)" True "E1 исполнитель доступен для следующего задания"

echo "## E2. Замена стенда с тем же IP после arm"
# Замена — в обход area-check (прямой docker compose, как посторонний оператор): изменяющая операция area-check
# сама подняла бы флаг zap_unproven до нового check (ZAP-06), и задание не дошло бы до gate.
A="$(start_audit home)" || fail "arm (E2)"; OLD_MAC="${ST_MAC}"
MARKER="${TAG}-b"
NEG_PRODUCTS=slow NEG_MARKER="${MARKER}" NT_ATTEST_DIR="$(cd web/.attest-v02dev && pwd)" docker compose --progress quiet \
  -p "${PROJECT}" -f web/areas/catalog.yaml -f "${NEG}" up --detach --wait --no-build --no-deps stand >/dev/null 2>&1 \
  || fail "E2 стенд не пересоздан"
load
check "$(docker inspect "${SD}" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')" "${ST_IP}" "E2 адрес нового стенда сохранён"
[ "${ST_MAC}" != "${OLD_MAC}" ] && ok "E2 MAC стенда изменился (${OLD_MAC} → ${ST_MAC})" || fail "E2 MAC не изменился"
h0="$(shits)"
code="$(call POST "/v1/audits/${A}/start")"; echo "     start: ${code} $(cat "${TMPD}/body")"
wait_done "${A}" >/dev/null; rid="$(gate_run_id)"
WAIT_S=1 evidence E2 "${A}" "${h0}" "${rid}" "${BOOT}"
checkp "${RES}" "FAILED/ANALYSIS_FAILED " "E2 исполнитель: нарушение целостности (peer_mac ≠ stand_mac билета), результат не публикуется"
# GATE-I02: gate сверил соседа соединения с MAC билета до отправки — подменённый стенд HTTP-запроса не получил.
check "${DELTA}" 0 "E2 стенд: ни одного HTTP-обращения к подменённому стенду"
[[ "${EXLOG}" == *"INTEGRITY (peer-mac)"* ]] && ok "E2 исполнитель: INTEGRITY (peer-mac)" || fail "E2 журнал исполнителя: ${EXLOG}"
[[ "${LED}" == *"${ST_MAC}"* ]] && [[ "${LED}" != *"${OLD_MAC}"* ]] && ok "E2 учёт: peer_mac — новый контейнер" || fail "E2 учёт: ${LED}"
check "${VER%%:*}" INVALID "E2 verify после замены стенда — отказ"
area_check && ok "E2 новая проверка области" || fail "E2 новая проверка области"; load

echo "## E3. Невозможность открыть слушатель 3128"
A="$(start_audit home)" || fail "arm (E3)"; h0="$(shits)"; rid0="$(gate_run_id)"
docker exec -d "${GW}" python3 -c "import socket,time  # NT_E2E_HOLD
s=socket.socket(); s.bind(('${GW_ZAP}', 3128)); s.listen(1); time.sleep(600)"
sleep 1
call POST "/v1/audits/${A}/start" >/dev/null
wait_done "${A}" >/dev/null
check "$(gate_run_id)" "${rid0}" "E3 прогон не открыт (run_id gate не изменился)"
WAIT_S=1 evidence E3 "${A}" "${h0}" "${rid0}" "${BOOT}"
checkp "${RES}" "FAILED/ANALYSIS_FAILED " "E3 исполнитель: ANALYSIS_FAILED"
check "${DELTA}" 0 "E3 стенд: обращений нет"
check "${VER%%:*}" INVALID "E3 verify при занятом адресе прокси — отказ"
unhold "${GW}"
for _ in $(seq 1 30); do [ "$(gp state | field_of 'd["proxy_listening"]')" = 0 ] && break; sleep 1; done
area_check && ok "E3 после освобождения адреса — check" || fail "E3 check после освобождения адреса"; load

echo "## E4. Исчерпание квоты прогонов gate (runs-limit)"
A="$(start_audit home)" || fail "arm (E4)"; h0="$(shits)"
fill="$(gp cycle 200 "${TAG}-q" "${ST_IP}:8080" "${BOOT}" "${ST_MAC}")"
check "$(field_of 'd["refused"]' <<<"${fill}")" "409 runs-limit" "E4 квота прогонов заполнена ($(field_of 'd["cycles"]' <<<"${fill}") циклов)"
rid0="$(gate_run_id)"
call POST "/v1/audits/${A}/start" >/dev/null
wait_done "${A}" >/dev/null
WAIT_S=1 evidence E4 "${A}" "${h0}" "${rid0}" "${BOOT}"
checkp "${RES}" "FAILED/ANALYSIS_FAILED " "E4 исполнитель: ANALYSIS_FAILED"
check "${DELTA}" 0 "E4 стенд: обращений нет"
check "${VER%%:*}" VALID "E4 очистка: gate неактивен"
docker rm -f "${GW}" >/dev/null; area_up slow "${MARKER}" && area_check && ok "E4 gate пересоздан, check" || fail "E4 восстановление"; load

echo "## E5. Поздний управляющий ответ (ctl-net gate: +1,2 с в каждую сторону, срок вызова 2 с)"
A="$(start_audit home)" || fail "arm (E5)"; h0="$(shits)"; rid0="$(gate_run_id)"
GWPID="$(docker inspect -f '{{.State.Pid}}' "${GW}")"
CTL_IF="$(nsenter -t "${GWPID}" -n ip -o -4 addr show | awk -v a="${GW_CTL}/" 'index($4, a) == 1 {print $2}')"
nsenter -t "${GWPID}" -n tc qdisc add dev "${CTL_IF}" root netem delay 1200ms && ok "E5 задержка на ${CTL_IF} gate" || fail "E5 tc netem"
call POST "/v1/audits/${A}/start" >/dev/null
wait_done "${A}" >/dev/null
nsenter -t "${GWPID}" -n tc qdisc del dev "${CTL_IF}" root; CTL_IF=""
sleep 3
rid="$(gate_run_id)"
WAIT_S=1 evidence E5 "${A}" "${h0}" "${rid}" "${BOOT}"
checkp "${RES}" "FAILED/ANALYSIS_FAILED " "E5 исполнитель: поздний ответ run/begin не принят — ANALYSIS_FAILED"
check "${DELTA}" 0 "E5 стенд: обращений нет"
echo "     gate после снятия задержки: $(gp state | field_of '"run_id=%s run_state=%s proxy_mode=%s quiesced=%s" % (d["run_id"], d["run_state"], d["proxy_mode"], d["quiesced"])')"
area_check && ok "E5 check после снятия задержки" || { gp end "${rid}" "${BOOT}" >/dev/null; area_check && ok "E5 check после run/end" || fail "E5 check"; }
load

echo "## E6. Перезапуск gate между arm и run/begin (GATE-I04)"
A="$(start_audit home)" || fail "arm (E6)"; h0="$(shits)"; OLD_BOOT="${BOOT}"
docker kill -s KILL "${GW}" >/dev/null && docker start "${GW}" >/dev/null; sleep 1
NEW_BOOT="$(gp state | field_of 'd["boot"]')"
[ "${NEW_BOOT}" != "${OLD_BOOT}" ] && ok "E6 новый boot ${NEW_BOOT}" || fail "E6 boot не изменился"
call POST "/v1/audits/${A}/start" >/dev/null
wait_done "${A}" >/dev/null
WAIT_S=1 evidence E6 "${A}" "${h0}" "-" "${NEW_BOOT}"
checkp "${RES}" "FAILED/AREA_CHANGED " "E6 исполнитель: AREA_CHANGED (boot билета ≠ boot gate)"
check "${DELTA}" 0 "E6 стенд: обращений нет"
check "$(gp state | field_of '"%s %s %s" % (d["run_id"], d["proxy_mode"], d["proxy_listening"])')" "None DRAINING 0" \
  "E6 новый gate: прогон не открыт, DRAINING, 3128 закрыт"
check "${VER%%:*}" INVALID "E6 verify: иной boot — отказ"
docker rm -f "$(role executor)" "$(role zap)" "${GW}" >/dev/null; area_up slow "${MARKER}" && area_check && ok "E6 check" || fail "E6 check"; load

echo "## E7. verify при установленном TCP-соединении с gate (GATE-I03)"
# Управление gate закрывает соединение без запроса по своему сроку чтения — поток соединений (каждое держится 1 с,
# новое каждые 0,1 с) до остановки, чтобы снимок verify застал установленное соединение.
docker exec -d "${EX}" python3 -c "import socket,threading,time  # NT_E2E_HOLD
def hold():
    try:
        s=socket.create_connection(('${GW_CTL}', 3129), timeout=2); time.sleep(1); s.close()
    except OSError:
        pass
end=time.monotonic()+600
while time.monotonic()<end:
    threading.Thread(target=hold, daemon=True).start(); time.sleep(0.1)"
sleep 1
v="$(AREA_OVERRIDES="${NEG}" "${AC[@]}" verify catalog 2>&1)"
[[ "${v}" == *INVALID*"TCP-соединения gate"* ]] && ok "E7 verify — отказ: $(grep -o 'TCP-соединения gate[^;]*' <<<"${v}" | head -n 1)" || fail "E7 verify: ${v}"
unhold "${EX}"; sleep 3; area_check && ok "E7 check после закрытия соединения" || fail "E7 check"; load

echo "## E8. Недоступность /proc для gate (пустой /proc/net/tcp процесса gate)"
A="$(start_audit home)" || fail "arm (E8)"; h0="$(shits)"
GWPID="$(docker inspect -f '{{.State.Pid}}' "${GW}")"
# Пустой tmpfs поверх /proc в пространстве монтирования gate (bind-mount на файлы pid-каталогов procfs не действует).
nsenter -t "${GWPID}" -m -- mount -t tmpfs -o size=4k,ro,nosuid,nodev,noexec none /proc && ok "E8 /proc gate замаскирован" \
  || fail "E8 маскирование /proc"
check "$(gp state | field_of '"%s %s %s" % (d["proxy_listening"], d["upstream_sockets"], d["quiesced"])')" "-1 -1 False" "E8 gate: /proc недоступен — quiesced=false (fail-closed)"
call POST "/v1/audits/${A}/start" >/dev/null
WAIT_S=40 evidence E8 "${A}" "${h0}" "$(gate_run_id)" "${BOOT}"
[[ "${EXLOG}" == *"unproven"* ]] || [[ "${RES}" == FAILED/ANALYSIS_FAILED* ]] && ok "E8 исполнитель: ${RES:-нет итога} ${EXLOG}" || fail "E8 исполнитель: ${RES} ${EXLOG}"
[[ "${RES}" != COMPLETED* ]] && ok "E8 нет COMPLETED" || fail "E8 COMPLETED без доказательства прекращения"
check "${VER%%:*}" INVALID "E8 verify — отказ"
check "$(available)" False "E8 исполнитель: в новых заданиях отказывает до пересоздания"
nsenter -t "${GWPID}" -m -- umount /proc 2>/dev/null
E8A="${A}"; recover
check "$(audit_state "${E8A}")" "FAILED AUDIT_INTERRUPTED" "E8 после пересоздания и перезапуска backend"

echo "## E9. Потеря ctl-net исполнителем во время шага"
A="$(start_audit products)" || fail "arm (E9)"; h0="$(shits)"; b0="$(begins)"
call POST "/v1/audits/${A}/start" >/dev/null
wait_begin "${b0}" && ok "E9 обмен со стендом начат" || fail "E9 обмен не начат"
rid="$(gate_run_id)"
docker network disconnect "${PROJECT}_ctl-net" "${EX}"
WAIT_S=40 evidence E9 "${A}" "${h0}" "-" "${BOOT}"
docker network connect --ip 10.231.40.34 "${PROJECT}_ctl-net" "${EX}"
echo "     учёт gate после восстановления ctl-net: $(ledger_summary "${rid}" "${BOOT}")"
[[ "${EXLOG}" == *"unproven"* ]] && ok "E9 исполнитель: Unproven (${EXLOG})" || fail "E9 исполнитель: ${RES} ${EXLOG}"
[[ "${RES}" != COMPLETED* ]] && ok "E9 нет COMPLETED" || fail "E9 COMPLETED"
check "${DELTA}" 1 "E9 стенд: одно обращение (начатый шаг)"
check "${VER%%:*}" INVALID "E9 verify — отказ"
E9A="${A}"; recover
check "$(audit_state "${E9A}")" "FAILED AUDIT_INTERRUPTED" "E9 после пересоздания и перезапуска backend"

echo "## E10. SIGKILL gate во время шага"
A="$(start_audit products)" || fail "arm (E10)"; h0="$(shits)"; b0="$(begins)"
call POST "/v1/audits/${A}/start" >/dev/null
# SIGKILL сразу после начала обмена: любой лишний вызов gate здесь (docker exec) позволяет шагу
# завершиться до kill, и сценарий проверяет уже не то. run_id после kill не получить (учёт gate недоступен).
wait_begin "${b0}" && docker kill -s KILL "${GW}" >/dev/null && ok "E10 обмен со стендом начат, gate убит" \
  || fail "E10 обмен не начат"
rid="-"
WAIT_S=40 evidence E10 "${A}" "${h0}" "${rid}" "${BOOT}"
[[ "${EXLOG}" == *"unproven"* ]] && ok "E10 исполнитель: Unproven (${EXLOG})" || fail "E10 исполнитель: ${RES} ${EXLOG}"
[[ "${RES}" != COMPLETED* ]] && ok "E10 нет COMPLETED" || fail "E10 COMPLETED"
[ "${DELTA}" -le 1 ] && ok "E10 стенд: не более одного обращения (+${DELTA})" || fail "E10 стенд +${DELTA}"
check "${VER%%:*}" INVALID "E10 verify — отказ"
E10A="${A}"; recover
check "$(audit_state "${E10A}")" "FAILED AUDIT_INTERRUPTED" "E10 после пересоздания и перезапуска backend"

if [ "${FAILS}" -ne 0 ]; then echo "GATE-E2E-CHECK: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "GATE-E2E-CHECK: ПРОЙДЕН"
