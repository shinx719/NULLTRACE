#!/usr/bin/env bash
# T-028 шаг 6 §15: негативные синтетические стенды и интеграционные проверки через web-zap (реальный ZAP 2.17.1).
# Запуск на хосте Docker из корня worktree v0.2.0 (sudo, если docker требует root):
#   bash web/scripts/web-zap-negative-check.sh   # поднимает области и стек v02dev в режиме web; в конце всё удаляет
# Только синтетические стенды разработки (catalog — негативный вариант, helpdesk — «стенд B») в изолированных
# областях; внешних систем нет. Поведение GET /products негативного стенда задаётся NEG_PRODUCTS
# (web/areas/negative/catalog.yaml, web/stands/negative/app.py); маркер очистки — случайный вымышленный NEG_MARKER.
#
# Сценарии (T-028 §4–§9, §14; D-017, Q16, Q20; V2-07, REQ-117):
#   1. Ответ 1 МиБ с маркером — COMPLETED исполнителя, снимок проверен backend, итог аудита FAILED/EXECUTOR_ERROR (Q20).
#   2. 7,5 МиБ — ниже лимита ответа API 8 МиБ: то же.
#   3. 8,5 МиБ — выше лимита API: zap_unproven; аудит RUNNING, слот занят; check без пересоздания не снимает флаг;
#      данные ZAP не очищены (положительный контроль маркера); пересоздание области — FAILED/AUDIT_INTERRUPTED.
#   4. 32 МиБ — ZAP не записывает сообщение: после D_drain — zap_unproven; отмена во время ожидания (Q16) — аудит
#      RUNNING до пересоздания области, затем CANCELLED.
#   5. Медленное тело (байт каждые 3 с, 24 с) — срок шага исполнителя истёк, конечное состояние — только после
#      завершения обмена web-zap со стендом; область до этого не освобождается.
#   6. Стенд молчит — web-zap закрывает соединение по T_z (504): FAILED, обмен завершён до конечного состояния.
#   7. Обрыв соединения стендом до ответа (RST, FIN) — запись 502: COMPLETED исполнителя, снимок проверен; требуется
#      ровно один физический запрос к стенду на шаг. ZAP 2.17.1 повторяет запрос (4 запроса) — выявленное нарушение
#      Q21: до решения эти две проверки проваливаются (T-028 §28.4).
#   8. Отмена во время медленного тела (V2-07, D-017) — CANCELLED только после записи ZAP; новых событий нет.
#   9. Редирект 302 на стенд B и страница со ссылками — запросов вне плана нет, Location не раскрывается;
#      Spider, AJAX Spider, Active Scan не запускаются (API web-zap: дополнений нет, сканов нет).
# После каждого сценария: план стенда (только маршруты плана), стенд B без запросов, состояние исполнителя (ping,
# quiesced), web-zap (сообщения, находки, очередь, маркер в /home/zap и /tmp), маркеры pending/unclean, RUNNING-аудиты.
# Наблюдатель API web-zap — только view-методы изнутри контейнера web-zap; ключ API не покидает контейнер.
# Коды: 0 — все проверки пройдены; 1 — провал. Ресурсы удаляются при выходе.
set -uo pipefail
cd "$(dirname "$0")/../.."
API="http://127.0.0.1:28000"
AC=(bash web/scripts/area-check.sh)
DC=(bash scripts/v02dev/dc.sh)
NEG=web/areas/negative/catalog.yaml
LABEL="org.nulltrace.test=web-zap-negative-check"
FAILS=0
TMPD="$(mktemp -d)"
be=nulltrace-v02dev-backend-1
MIB=1048576

source web/scripts/web-mode-lib.sh

NEG_MARKER="NTNEG$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"  # вымышленный, на один запуск; не выводится
export NEG_MARKER

cleanup() {
  V02DEV_WEB=catalog "${DC[@]}" down --remove-orphans >/dev/null 2>&1
  "${AC[@]}" down catalog >/dev/null 2>&1; "${AC[@]}" down helpdesk >/dev/null 2>&1
  rm -rf "${TMPD}"
}
trap cleanup EXIT

# --- наблюдение ------------------------------------------------------------------------------------------------------
role_id() { docker ps -q --filter label=org.nulltrace.area=catalog --filter "label=org.nulltrace.area.role=$1" | head -n 1; }
exec_state() {  # исполнитель через сокет области (из backend): available, quiesced
  docker exec "${be}" python -c '
from pathlib import Path
from nulltrace_webcore import protocol as p, transport
sock = Path("/run/nulltrace-web/executor.sock")
def ask(req, key):
    try:
        r = transport.call(sock, req, None)
    except Exception:
        return "?"
    return r.fields[key] if r.ok else "?"
print("available=%s quiesced=%s" % (ask(p.Ping(), "available"), ask(p.Quiesced(), "quiesced")))' 2>/dev/null
}
zap_view() {  # view-методы API web-zap изнутри контейнера (ключ — секрет контейнера) → «имя=значение»
  docker exec "$(role_id zap)" sh -c '
k="$(cat /run/secrets/zap_api_key)"
v() { curl -s -m 5 -H "X-ZAP-API-Key: ${k}" "http://127.0.0.1:8090/JSON/$1/" | tr -d " \n"; }
printf "messages=%s alerts=%s records=%s spider=%s ajax=%s ascan=%s" \
  "$(v core/view/numberOfMessages | sed -n "s/.*\"numberOfMessages\":\"\([0-9]*\)\".*/\1/p")" \
  "$(v core/view/numberOfAlerts | sed -n "s/.*\"numberOfAlerts\":\"\([0-9]*\)\".*/\1/p")" \
  "$(v pscan/view/recordsToScan | sed -n "s/.*\"recordsToScan\":\"\([0-9]*\)\".*/\1/p")" \
  "$(v spider/view/scans | sed -n "s/.*\"code\":\"\([a-z_]*\)\".*/\1/p;s/.*\"scans\":\(\[[^]]*\]\).*/\1/p")" \
  "$(v ajaxSpider/view/status | sed -n "s/.*\"code\":\"\([a-z_]*\)\".*/\1/p;s/.*\"status\":\"\([a-z]*\)\".*/\1/p")" \
  "$(v ascan/view/scans | sed -n "s/.*\"code\":\"\([a-z_]*\)\".*/\1/p;s/.*\"scans\":\(\[[^]]*\]\).*/\1/p")"' 2>/dev/null
}
zap_marker_files() {  # число файлов web-zap (/home/zap, /tmp) с маркером; маркер — через stdin, не в аргументах
  docker exec -i "$(role_id zap)" sh -c 'read -r m; grep -rlF -- "${m}" /home/zap /tmp 2>/dev/null | wc -l' \
    <<<"${NEG_MARKER}" 2>/dev/null | tr -d ' '
}
attest_markers() { find web/.attest-v02dev -maxdepth 1 \( -name 'pending-*' -o -name 'unclean-*' \) 2>/dev/null | wc -l; }
running_audits() { call GET "/v1/audits?limit=100" >/dev/null; field 'sum(1 for a in d["items"] if a["status"] == "RUNNING")'; }
exec_log() {  # события исполнителя по заданию (без данных стенда)
  docker logs "$(role_id executor)" 2>&1 | grep -F "job $1" | sed -n 's/.*job [0-9a-f-]*:\{0,1\} //p' | tr '\n' ';'
}
plan_log() {  # события стенда начиная со строки $1 (1-based) → «событие метод шаблон[ код]»;…
  stand_log catalog | tail -n +"$1" | tr '\n' ';'
}
log_lines() { stand_log catalog | wc -l; }
leaks() {  # Location и маркер в журналах backend и исполнителя → число строк
  { docker logs "${be}" 2>&1; docker logs "$(role_id executor)" 2>&1; } | grep -cF -e 'stand-helpdesk' -e "${NEG_MARKER}" || true
}

area_check() {  # check области catalog → вывод в ${TMPD}/check; код check
  AREA_OVERRIDES="${NEG}" "${AC[@]}" check catalog >"${TMPD}/check" 2>&1
}
cleared() {  # check: трафик через web-zap только после quiesced = true (ZAP-09); исполнитель принял area-zap-clear/1
  ! grep -q 'UNDETERMINED: прокси' "${TMPD}/check" && grep -q 'web-zap доказан чистым' "${TMPD}/check"
}
check_why() { grep -m1 -E 'НЕ ПОДТВЕРЖДЕНО|UNDETERMINED|ВНИМАНИЕ|FAIL' "${TMPD}/check"; }
set_mode() {  # режим GET /products → стенд пересоздан с новым поведением, область подтверждена заново (check)
  export NEG_PRODUCTS="$1"
  if AREA_OVERRIDES="${NEG}" "${AC[@]}" up catalog >/dev/null && area_check && cleared; then
    ok "стенд в режиме ${1}; check: quiesced=true до трафика через web-zap, area-zap-clear/1 принят"
  else fail "режим ${1}: up/check ($(check_why))"; return 1; fi
}
recreate() {  # пересоздание области (T-028 §4.4): down → up → check; newSession для снятия флага не используется
  "${AC[@]}" down catalog >/dev/null 2>&1
  if AREA_OVERRIDES="${NEG}" "${AC[@]}" up catalog >/dev/null && area_check && cleared; then
    ok "область пересоздана (down/up/check): новый web-zap, area-zap-clear/1 принят"
  else fail "пересоздание области ($(check_why))"; fi
}
start_audit() {  # маршруты... → аудит запущен по билету execute; id в ${A}
  local t; t="$(approved_target "$@")" || { fail "approve ($*)"; return 1; }
  A="$(new_audit "${t}")"; arm_audit "${A}" || fail "arm execute"
  check "$(call POST "/v1/audits/${A}/start")" 202 "start (${*})"
}
wait_exec() {  # аудит, шаблон события исполнителя, предел, с → 0, если событие появилось
  local i; for i in $(seq 1 $(( $3 * 2 ))); do exec_log "$1" | grep -q -- "$2" && return 0; sleep 0.5; done; return 1
}
clean_after() {  # итог очистки после конечного состояния: исполнитель свободен, web-zap пуст, маркеров нет, слот свободен
  # quiesced = true — только под маркером pending check (ZAP-09); вне check — false при любом состоянии
  check "$(exec_state)" "available=True quiesced=False" "исполнитель доступен (ping.available), маркера check нет"
  check "$(zap_view | cut -d' ' -f1-3)" "messages=0 alerts=0 records=0" "web-zap: сессия очищена"
  check "$(zap_marker_files)" 0 "web-zap: файлов с маркером нет (/home/zap, /tmp)"
  check "$(attest_markers)" 0 "маркеры pending/unclean отсутствуют"
  check "$(running_audits)" 0 "слот backend свободен (RUNNING-аудитов нет)"
}
helpdesk_hits() { hits helpdesk; }

# --- подготовка ------------------------------------------------------------------------------------------------------
echo "## 0. Области и стек v02dev в режиме web; негативный стенд"
dev_before="$(docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep ':dev ' | sort)"
"${AC[@]}" build >/dev/null || { fail "сборка образов областей"; exit 1; }
"${AC[@]}" up helpdesk >/dev/null && "${AC[@]}" check helpdesk >/dev/null || { fail "область helpdesk"; exit 1; }
export NEG_PRODUCTS=slow
AREA_OVERRIDES="${NEG}" "${AC[@]}" up catalog >/dev/null && AREA_OVERRIDES="${NEG}" "${AC[@]}" check catalog >/dev/null \
  || { fail "область catalog (негативный стенд)"; exit 1; }
V02DEV_WEB=catalog "${DC[@]}" up --build --detach --wait >/dev/null 2>&1 || { fail "стек v02dev в режиме web"; exit 1; }
ok "области подтверждены, стек v02dev в режиме web запущен"
check "$(docker inspect "$(stand_id catalog)" --format '{{.Config.Image}}')" "nulltrace-stand-negative:v02dev" "стенд области — негативный"
hb="$(helpdesk_hits)"

big_ok() {  # размер, подпись — COMPLETED исполнителя, снимок проверен, Q20
  set_mode "size:$1" || return
  local m; m="$(( $(log_lines) + 1 ))"
  start_audit products || return
  sealed_ok "${A}"
  check "$(wait_final "${A}" 90)" "FAILED EXECUTOR_ERROR" "${2}: итог аудита до T-029 (Q20)"
  check "$(backend_result "${A}")" "COMPLETED/None 1/1" "${2}: исполнитель COMPLETED"
  wait_stand "^request GET /products 200" 5
  check "$(backend_obs "${A}")" "verified: steps 1;" "${2}: backend загрузил и проверил снимок"
  check "$(plan_log "${m}")" "request-begin GET /products;request GET /products 200;" "${2}: стенд — только шаг плана"
  clean_after
}

echo "## 1. Ответ 1 МиБ с маркером (T-028 §8, §9)"
big_ok "${MIB}" "1 МиБ"

echo "## 2. Ответ 7,5 МиБ — ниже лимита ответа API 8 МиБ (§9)"
big_ok "$(( 15 * MIB / 2 ))" "7,5 МиБ"

echo "## 3. Ответ 8,5 МиБ — выше лимита API: zap_unproven (§4.4, §6, §9)"
set_mode "size:$(( 17 * MIB / 2 ))"
m="$(( $(log_lines) + 1 ))"
start_audit products
wait_exec "${A}" "zap unproven" 90 && ok "исполнитель: zap unproven ($(exec_log "${A}"))" || fail "zap unproven не зафиксирован: $(exec_log "${A}")"
sleep 2
check "$(audit_state "${A}")" "RUNNING None" "аудит RUNNING: остановка не подтверждена (D-017)"
check "$(running_audits)" 1 "слот backend занят"
check "$(exec_state)" "available=False quiesced=False" "исполнитель недоступен (zap_unproven)"
check "$(plan_log "${m}")" "request-begin GET /products;request GET /products 200;" "стенд — только шаг плана"
[ "$(zap_marker_files)" -ge 1 ] && ok "положительный контроль: данные ZAP не очищены (newSession не выполнялся)" \
  || fail "положительный контроль маркера: файлов с маркером нет"
area_check
cleared && fail "check без пересоздания принят area-zap-clear/1" \
  || ok "check без пересоздания area-zap-clear/1 не принят ($(check_why))"
check "$(exec_state)" "available=False quiesced=False" "check без пересоздания флаг не снимает"
check "$(audit_state "${A}")" "RUNNING None" "аудит по-прежнему RUNNING"
recreate
check "$(wait_final "${A}" 120)" "FAILED AUDIT_INTERRUPTED" "после пересоздания: прежний экземпляр завершён"
clean_after

echo "## 4. Ответ 32 МиБ — ZAP не записывает сообщение; отмена во время ожидания (§6, Q16)"
set_mode "size:$(( 32 * MIB ))"
m="$(( $(log_lines) + 1 ))"
start_audit products
wait_stand "^request GET /products 200" 30 && ok "стенд отдал ответ целиком" || fail "стенд не завершил ответ"
sleep 3
check "$(call POST "/v1/audits/${A}/cancel")" 202 "cancel во время ожидания записи ZAP"
check "$(zap_view | cut -d' ' -f1)" "messages=0" "записи сообщения в web-zap нет"
wait_exec "${A}" "zap unproven" 90 && ok "исполнитель: zap unproven после D_drain ($(exec_log "${A}"))" \
  || fail "zap unproven не зафиксирован: $(exec_log "${A}")"
sleep 2
check "$(audit_state "${A}")" "RUNNING None" "отмена не подтверждена: аудит RUNNING (D-017, Q16)"
check "$(running_audits)" 1 "слот backend занят"
check "$(exec_state)" "available=False quiesced=False" "исполнитель недоступен (zap_unproven)"
check "$(plan_log "${m}")" "request-begin GET /products;request GET /products 200;" "стенд — только шаг плана"
recreate
check "$(wait_final "${A}" 120)" "CANCELLED None" "после пересоздания: отмена подтверждена"
clean_after

echo "## 5. Медленное тело: байт каждые 3 с, 24 с (§6, E10b)"
set_mode "drip:24"
m="$(( $(log_lines) + 1 ))"
start_audit products
wait_stand "^request-begin GET /products" 10 || fail "запрос не начат"
sleep 10
check "$(audit_state "${A}")" "RUNNING None" "через 10 с (срок шага 5 с истёк): аудит RUNNING, область не освобождена"
check "$(running_audits)" 1 "слот backend занят"
exec_log "${A}" | grep -q 'finished' && fail "исполнитель завершил задание до записи ZAP" \
  || ok "исполнитель: задание не завершено до записи ZAP ($(exec_log "${A}"))"
check "$(wait_final "${A}" 60)" "FAILED EXECUTOR_ERROR" "конечное состояние"
check "$(plan_log "${m}")" "request-begin GET /products;request GET /products 200;" \
  "обмен web-zap со стендом завершён до конечного состояния"
before="$(plan_log "${m}")"; sleep 5
check "$(plan_log "${m}")" "${before}" "после конечного состояния событий нет"
echo "INFO: исполнитель: $(exec_log "${A}")"
clean_after

echo "## 6. Стенд молчит: web-zap закрывает соединение по T_z (§5 п. 7, E7)"
set_mode "hang:12"
m="$(( $(log_lines) + 1 ))"
start_audit products
check "$(wait_final "${A}" 60)" "FAILED EXECUTOR_ERROR" "конечное состояние"
check "$(backend_result "${A}")" "FAILED/STEP_FAILED 1/1" "исполнитель: 504 от web-zap — STEP_FAILED"
check "$(plan_log "${m}")" "request-begin GET /products;closed-by-client GET /products;" \
  "web-zap закрыл соединение со стендом до конечного состояния"
clean_after

abort_case() {  # режим стенда, событие стенда, подпись — обрыв соединения стендом до ответа (Q21)
  set_mode "$1" || return
  local m events n; m="$(( $(log_lines) + 1 ))"
  start_audit products || return
  sealed_ok "${A}"
  check "$(wait_final "${A}" 60)" "FAILED EXECUTOR_ERROR" "${3}: итог аудита до T-029 (Q20)"
  check "$(backend_result "${A}")" "COMPLETED/None 1/1" "${3}: исполнитель: ответ web-zap (502) — шаг выполнен"
  check "$(backend_obs "${A}")" "verified: steps 1;" "${3}: backend загрузил и проверил снимок"
  sleep 2
  events="$(plan_log "${m}" | tr ';' '\n' | grep -v '^$')"
  check "$(grep -cv -E "^(request-begin|$2) GET /products\$" <<<"${events}")" 0 "${3}: стенд — только маршрут плана GET /products"
  n="$(grep -c '^request-begin GET /products$' <<<"${events}")"
  check "$(grep -c "^$2 GET /products\$" <<<"${events}")" "${n}" "${3}: каждый запрос завершён до конечного состояния"
  # T-027/T-028: один физический запрос на шаг. ZAP 2.17.1 (network 0.33.0) повторяет запрос при I/O-ошибке до ответа
  # (maxRetriesOnIoError = 3, без настройки) — до решения Q21 это выявленное нарушение, проверка не ослабляется.
  check "${n}" 1 "${3}: ровно один физический запрос к стенду на шаг (Q21)"
  clean_after
}

echo "## 7. Обрыв соединения стендом до ответа: RST и FIN (Q21)"
abort_case reset reset "RST"
abort_case close closed "FIN"

echo "## 8. Отмена во время медленного тела (V2-07, D-017)"
set_mode "drip:15"
m="$(( $(log_lines) + 1 ))"
start_audit products
wait_stand "^request-begin GET /products" 10 || fail "запрос не начат"
sleep 2
check "$(call POST "/v1/audits/${A}/cancel")" 202 "cancel во время передачи тела"
sleep 4
check "$(audit_state "${A}")" "RUNNING None" "до записи ZAP отмена не подтверждена (аудит RUNNING)"
check "$(wait_final "${A}" 60)" "CANCELLED None" "аудит остановлен"
check "$(backend_result "${A}")" "STOPPED/None 0/1" "исполнитель STOPPED"
check "$(plan_log "${m}")" "request-begin GET /products;request GET /products 200;" \
  "обмен web-zap со стендом завершён до конечного состояния"
before="$(plan_log "${m}")"; sleep 5
check "$(plan_log "${m}")" "${before}" "после конечного состояния событий нет"
clean_after

echo "## 9. Редирект, ссылки на стенд B; Spider, AJAX Spider, Active Scan (§5 п. 8, §4.1)"
set_mode slow
m="$(( $(log_lines) + 1 ))"
start_audit home about product
sealed_ok "${A}"
check "$(wait_final "${A}" 60)" "FAILED EXECUTOR_ERROR" "итог аудита до T-029 (Q20)"
check "$(backend_result "${A}")" "COMPLETED/None 3/3" "исполнитель COMPLETED"
check "$(backend_obs "${A}")" "verified: steps 3;" "backend загрузил и проверил снимок"
wait_stand "^request GET /products/{id:int} 302" 5
check "$(plan_log "${m}")" "request GET / 200;request GET /about 200;request GET /products/{id:int} 302;" \
  "стенд — только маршруты плана; 302 не выполняется"
sleep 5
check "$(plan_log "${m}")" "request GET / 200;request GET /about 200;request GET /products/{id:int} 302;" \
  "через 5 с новых запросов нет (ссылки и ресурсы не запрашиваются)"
check "$(helpdesk_hits)" "${hb}" "запросов к стенду B нет за все сценарии"
check "$(zap_view | cut -d' ' -f4-6)" "spider=no_implementor ajax=no_implementor ascan=[]" \
  "web-zap: Spider и AJAX Spider отсутствуют, активных сканов нет"
check "$(leaks)" 0 "Location и маркер не раскрыты в журналах backend и исполнителя"
clean_after

echo "## 10. v0.1.0 и остатки"
check "$(docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep ':dev ' | sort)" "${dev_before}" \
  "образы v0.1.0 (:dev) не изменились"

if [ "${FAILS}" -ne 0 ]; then echo "WEB-ZAP-NEGATIVE-CHECK: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "WEB-ZAP-NEGATIVE-CHECK: ПРОЙДЕН"
