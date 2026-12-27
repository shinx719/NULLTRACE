#!/usr/bin/env bash
# Сквозная проверка режима web (T-027, review #13/#14): backend ↔ web-executor через настоящий транспорт v2 (UDS
# в volume области), допуск и исполнение по билетам area-check, V2-07 и негативные синтетические стенды.
# Запуск на хосте Docker из корня worktree v0.2.0 (sudo, если docker требует root):
#   bash web/scripts/web-mode-check.sh        # поднимает области и стек v02dev в режиме web; в конце всё удаляет
# Только синтетические стенды разработки (catalog, helpdesk, negative) в изолированных областях; внешних систем нет.
#
# Проверки:
#   1. Транспорт: backend (без Docker socket, группа 10020) отвечает исполнителю области через UDS; ping.
#   2. Допуск: без билета — 409 ADMISSION_REJECTED; с билетом arm admit — ревизия APPROVED.
#   3. Исполнение: без билета execute — FAILED/EXECUTOR_START_FAILED и ни одного запроса к стенду; с билетом —
#      исполнитель выполнил план (COMPLETED 2/2 в журнале backend), стенд получил ровно запросы плана; backend
#      загрузил и проверил снимок наблюдений web-zap (T-028 шаг 5: страницы, digest, семантика плана — сводка
#      «observations verified» в журнале, отказов нет); аудит COMPLETED, снимок и находки сохранены (T-029).
#   4. Негативный стенд (web/areas/negative/catalog.yaml) после нового check:
#      a) редирект 302 на стенд B (маршрут product) не выполняется: запросов к стенду B (helpdesk) нет;
#      b) страница со ссылками и ресурсами на стенд B и внешний адрес: запрашивается только маршрут плана;
#      c) V2-07, T-028 §4.3, §19.2: остановка во время уже начатого HTTP-запроса — аудит CANCELLED только после
#         завершения обмена web-zap со стендом (ответ стенда или тайм-аут ZAP T_z, запись ZAP) и очистки; новых
#         запросов и событий соединения после конечного состояния нет;
#      d) DNS: второй участник с тем же именем стенда (неоднозначный ответ, имитация rebinding) — FAILED/AREA_CHANGED
#         у исполнителя, запросов к стенду нет.
#   5. Переключение режима (T-027 §8, scripts/v02dev/switch-executor.sh): при RUNNING-аудите (тело стенда 24 с, cancel
#      запрошен, остановка не подтверждена) — отказ без изменений;
#      после конечного статуса — web:catalog → web:helpdesk с подтверждённой остановкой прежнего исполнителя.
#   WMC_SWITCH_DELAY_S (по умолчанию 0) — только для регрессии раздела 5: пауза между началом запроса на стенде и
#   вызовом переключения (детерминированная проверка гонки «аудит завершился до проверки RUNNING»).
# Коды: 0 — все проверки пройдены; 1 — провал. Ресурсы (области, стек v02dev, временный контейнер) удаляются при выходе.
set -uo pipefail
cd "$(dirname "$0")/../.."
API="http://127.0.0.1:28000"
AC=(bash web/scripts/area-check.sh)
DC=(bash scripts/v02dev/dc.sh)
NEG=web/areas/negative/catalog.yaml
LABEL="org.nulltrace.test=web-mode-check"
FAILS=0
TMPD="$(mktemp -d)"

# Общие функции (ok/fail/check, API, журналы) — web/scripts/web-mode-lib.sh.
source web/scripts/web-mode-lib.sh

cleanup() {
  docker rm -f $(docker ps -aq --filter "label=${LABEL}") >/dev/null 2>&1
  V02DEV_WEB=catalog "${DC[@]}" down --remove-orphans >/dev/null 2>&1     || V02DEV_WEB=helpdesk "${DC[@]}" down --remove-orphans >/dev/null 2>&1
  "${AC[@]}" down catalog >/dev/null 2>&1; "${AC[@]}" down helpdesk >/dev/null 2>&1
  rm -rf "${TMPD}"
}
trap cleanup EXIT


# --- подготовка ------------------------------------------------------------------------------------------------------
echo "## 0. Области и стек v02dev в режиме web"
"${AC[@]}" build >/dev/null || { fail "сборка образов областей"; exit 1; }
"${AC[@]}" up catalog >/dev/null && "${AC[@]}" up helpdesk >/dev/null || { fail "области не подняты"; exit 1; }
"${AC[@]}" check catalog >/dev/null || { fail "check catalog"; exit 1; }
V02DEV_WEB=catalog "${DC[@]}" up --build --detach --wait >/dev/null 2>&1 || { fail "стек v02dev в режиме web"; exit 1; }
ok "область catalog подтверждена, стек v02dev в режиме web запущен"

echo "## 1. Транспорт v2: backend ↔ web-executor через UDS области"
be=nulltrace-v02dev-backend-1
mounts="$(docker inspect "${be}" --format '{{range .Mounts}}{{.Type}}:{{.Name}}{{.Source}}->{{.Destination}} {{end}}')"
if [[ "${mounts}" == *"volume:nulltrace-v02dev-area-catalog_web-socket"* ]] && [[ "${mounts}" != *docker.sock* ]]; then
  ok "backend: volume сокета области catalog, Docker socket не смонтирован"
else fail "монтирования backend: ${mounts}"; fi
check "$(docker exec "${be}" id -G | tr ' ' '\n' | grep -cx 10020)" 1 "backend в группе сокета 10020"
check "$(docker exec "${be}" python -c 'from pathlib import Path; from nulltrace.web.socket_executor import SocketWebExecutor as E
e = E(socket_path=Path("/run/nulltrace-web/executor.sock")); print(e.available(), e.engine_version)')" \
  "True web-executor-0.2.0" "SocketWebExecutor.available() по настоящему транспорту"
check "$(docker inspect "${be}" --format '{{json .NetworkSettings.Networks}}' | grep -c 'area')" 0 "backend не в сети области"

echo "## 2. Допуск ревизии (admit)"
call POST /v1/targets "{\"name\":\"web-mode-noticket-$(date +%s%N)\",\"target_type\":\"WEB_APPLICATION\",\"stand_id\":\"catalog\",\"route_ids\":[\"home\"],\"declaration\":true}" >/dev/null
t0="$(field 'd["id"]')"; call GET "/v1/targets/${t0}/revisions" >/dev/null; r0="$(field 'd[0]["id"]')"
check "$(call POST "/v1/targets/${t0}/revisions/${r0}/approve") $(field 'd["error"]["code"]')" "409 ADMISSION_REJECTED" \
  "approve без билета admit — отказ исполнителя"
T="$(approved_target home about)" && ok "approve с билетом arm admit — ревизия APPROVED" || fail "approve с билетом"

echo "## 3. Исполнение плана на стенде catalog"
h0="$(hits catalog)"
A="$(new_audit "${T}")"
check "$(call POST "/v1/audits/${A}/start")" 202 "start без билета execute принят backend"
check "$(wait_final "${A}")" "FAILED EXECUTOR_START_FAILED" "исполнитель отказал до запуска (AREA_UNCONFIRMED)"
check "$(hits catalog)" "${h0}" "без билета — ни одного запроса к стенду"
A="$(new_audit "${T}")"; arm_audit "${A}" || fail "arm execute"
check "$(call POST "/v1/audits/${A}/start")" 202 "start с билетом"
sealed_ok "${A}"
check "$(wait_final "${A}")" "COMPLETED None" "аудит завершён: снимок и находки сохранены (T-029)"
check "$(stored_results "${A}")" "nulltrace-norm/2 steps=2 findings>0 v2" "результаты доступны через API"
call GET "/v1/audits/${A}/summary" >/dev/null; echo "     summary: $(cat "${TMPD}/body")"
call GET "/v1/audits/${A}/findings?limit=100" >/dev/null
echo "     findings: $(field '[(f["rule_id"], f["severity"], f["endpoint"]["method"], f["endpoint"]["path"], f["observed_statuses"], f["fingerprint"][:19]) for f in d["items"]]')"
check "$(backend_obs "${A}")" "verified: steps 2;" "backend загрузил и проверил снимок web-zap (шаг 5 §15)"
docker logs nulltrace-v02dev-backend-1 2>&1 | grep -F "audit ${A}: observations verified"
check "$(backend_result "${A}")" "COMPLETED/None 2/2" "исполнитель выполнил план (журнал backend)"
wait_hits catalog "$((h0 + 2))"
check "$(hits catalog)" "$((h0 + 2))" "стенд получил ровно два запроса плана"
check "$(stand_log catalog | grep '^request ' | tail -n 2 | tr '\n' ';')" "request GET / 200;request GET /about 200;" "запросы — маршруты плана"

echo "## 4. Негативный стенд (web/areas/negative/catalog.yaml) — после нового check"
AREA_OVERRIDES="${NEG}" "${AC[@]}" up catalog >/dev/null || fail "негативный стенд не поднят"
AREA_OVERRIDES="${NEG}" "${AC[@]}" check catalog >/dev/null && ok "check: границы области с негативным стендом подтверждены" \
  || fail "check области с негативным стендом"
check "$(docker inspect "$(stand_id catalog)" --format '{{.Config.Image}}')" \
  "nulltrace-stand-negative:v02dev" "стенд области — негативный"
hb="$(hits helpdesk)"

echo "### 4a. Редирект 302 на стенд B"
T="$(approved_target product)" || fail "approve (product)"
A="$(new_audit "${T}")"; arm_audit "${A}"; call POST "/v1/audits/${A}/start" >/dev/null
sealed_ok "${A}"
wait_final "${A}" >/dev/null
check "$(backend_result "${A}")" "COMPLETED/None 1/1" "302 — обычный ответ шага, редирект не выполняется"
wait_stand '^request GET /products/{id:int} 302' 5 || diag catalog
check "$(stand_log catalog | grep '^request ' | tail -n 1)" "request GET /products/{id:int} 302" "стенд ответил 302"
check "$(hits helpdesk)" "${hb}" "запросов к стенду B нет"

echo "### 4b. Ссылки и ресурсы на стенд B и внешний адрес (scope-escape)"
h0="$(hits catalog)"
T="$(approved_target about)" || fail "approve (about)"
A="$(new_audit "${T}")"; arm_audit "${A}"; call POST "/v1/audits/${A}/start" >/dev/null
sealed_ok "${A}"
wait_final "${A}" >/dev/null
check "$(backend_result "${A}")" "COMPLETED/None 1/1" "выполнен только маршрут плана"
wait_hits catalog "$((h0 + 1))"
check "$(hits catalog)" "$((h0 + 1))" "стенд получил ровно один запрос"
check "$(hits helpdesk)" "${hb}" "ссылки и ресурсы на стенд B не запрашиваются"

echo "### 4c. V2-07: остановка во время уже начатого HTTP-запроса"
T="$(approved_target products about)" || fail "approve (products, about)"
A="$(new_audit "${T}")"; arm_audit "${A}"
b0="$(stand_log catalog | grep -c '^request-begin ' || true)"
call POST "/v1/audits/${A}/start" >/dev/null
for _ in $(seq 1 40); do [ "$(stand_log catalog | grep -c '^request-begin ' || true)" -gt "${b0}" ] && break; sleep 0.1; done
check "$(stand_log catalog | grep '^request-begin ' | tail -n 1)" "request-begin GET /products" "запрос начат, стенд задерживает ответ"
check "$(call POST "/v1/audits/${A}/cancel")" 202 "cancel во время запроса"
check "$(wait_final "${A}")" "CANCELLED None" "аудит остановлен"
# План — в порядке манифеста: about (выполнен), затем products (остановлен во время запроса).
check "$(backend_result "${A}")" "STOPPED/None 1/2" "исполнитель: STOPPED, начатый шаг не засчитан"
# T-028: клиент стенда — web-zap; закрытие соединения исполнителем обмен ZAP со стендом не прекращает (E3).
# Конечное состояние — только после записи ZAP (§19.2): ответ стенда через 4 с или тайм-аут ZAP T_z = 4 с.
final_log="$(stand_log catalog | tail -n 2 | tr '\n' ';')"
end_re='^request-begin GET /products;(closed-by-client GET /products|request GET /products 200);$'
if [[ "${final_log}" =~ ${end_re} ]]; then
  ok "обмен web-zap со стендом завершён до конечного состояния (${final_log})"
else fail "обмен со стендом не завершён к конечному состоянию: ${final_log}"; fi
sleep 6  # дольше задержки стенда (4 с) и T_z: поздний ответ и новые запросы были бы видны
check "$(stand_log catalog | tail -n 2 | tr '\n' ';')" "${final_log}" \
  "после конечного состояния событий соединения и новых запросов нет"

echo "### 4d. Имя стенда не используется (T-028 AG-06): второй участник с именем стенда в stand-net"
# Исполнитель вне stand-net и имя стенда не разрешает; gate соединяется по адресу стенда из конфигурации, а
# идентичность конечной точки — peer_mac учёта = MAC стенда из билета. Посторонний участник с псевдонимом стенда
# не получает запросов; состав области нарушен — печати нет, COMPLETED не публикуется, подтверждение аннулировано.
T="$(approved_target home)" || fail "approve (home)"
A="$(new_audit "${T}")"; arm_audit "${A}"
net="$(docker network ls -q --filter label=org.nulltrace.area=catalog --filter label=com.docker.compose.network=stand-net)"
docker run -d --rm --label "${LABEL}" --network "${net}" --network-alias stand-catalog --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true nulltrace-stand-negative:v02dev python3 -c 'import time; time.sleep(120)' >/dev/null \
  || fail "временный участник не запущен"
h0="$(hits catalog)"
call POST "/v1/audits/${A}/start" >/dev/null
seal_audit "${A}"; check "$? $(grep -c 'ОТКАЗ seal (catalog): area-event' "${TMPD}/seal")" "1 1" "seal: посторонний участник stand-net — отказ"
wait_final "${A}" >/dev/null
check "$(backend_result "${A}")" "FAILED/AREA_CHANGED 1/1" "исполнитель: без печати результат не публикуется"
wait_hits catalog "$((h0 + 1))"
check "$(hits catalog)" "$((h0 + 1))" "запрос получил стенд области (не участник с его именем)"
docker rm -f $(docker ps -aq --filter "label=${LABEL}") >/dev/null 2>&1
check "$(AREA_OVERRIDES="${NEG}" "${AC[@]}" verify catalog >/dev/null 2>&1; echo $?)" 1 "verify: посторонний участник был в stand-net — подтверждение аннулировано"
AREA_OVERRIDES="${NEG}" "${AC[@]}" check catalog >/dev/null && ok "check после удаления временного участника" || fail "check после удаления временного участника"

echo "## 5. Переключение режима (§8)"
# Аудит удерживается в RUNNING детерминированно (не временем ответа стенда): GET /products — тело 24 с (drip:24),
# cancel — сразу после начала запроса (до срока шага 5 с, итог CANCELLED); конечное состояние — только после записи
# ZAP и run/end gate (T-028 §19.2, §28.7.4, D-017). Обмен со стендом ограничен D_gate = 6 с (gate закрывает его),
# поэтому окно — около 6 с, а не 24 с. Переключение вызывается в этом окне: отказ при RUNNING и при запрошенной, но не
# подтверждённой остановке. Прежний вариант (ответ стенда 4 с) давал гонку: аудит завершался до проверки RUNNING
# (воспроизводится WMC_SWITCH_DELAY_S=8).
if NEG_PRODUCTS=drip:24 AREA_OVERRIDES="${NEG}" "${AC[@]}" up catalog >/dev/null \
  && NEG_PRODUCTS=drip:24 AREA_OVERRIDES="${NEG}" "${AC[@]}" check catalog >/dev/null; then
  ok "стенд: GET /products — тело 24 с; check подтверждён"
else fail "стенд drip:24: up/check"; fi
T="$(approved_target products)" || fail "approve (products)"
A="$(new_audit "${T}")"; arm_audit "${A}"
b0="$(stand_log catalog | grep -c '^request-begin ' || true)"
call POST "/v1/audits/${A}/start" >/dev/null
for _ in $(seq 1 40); do [ "$(stand_log catalog | grep -c '^request-begin ' || true)" -gt "${b0}" ] && break; sleep 0.1; done
check "$(call POST "/v1/audits/${A}/cancel")" 202 "cancel во время запроса (до срока шага)"
sleep "${WMC_SWITCH_DELAY_S:-0}"
out="$(bash scripts/v02dev/switch-executor.sh web helpdesk 2>&1)"; rc=$?
check "${rc} $(grep -c 'RUNNING-аудитов: 1' <<<"${out}")" "1 1" "переключение при RUNNING-аудите — отказ"
check "$(docker inspect "${be}" --format '{{.State.Status}}')" running "backend и режим не изменены"
check "$(audit_state "${A}" | cut -d' ' -f1)" RUNNING "после отказа аудит ещё RUNNING (окно не истекло)"
check "$(wait_final "${A}")" "CANCELLED None" "аудит остановлен до переключения"
out="$(bash scripts/v02dev/switch-executor.sh web helpdesk 2>&1)"; rc=$?
check "${rc} $(tail -n 1 <<<"${out}")" "0 OK:   режим web:helpdesk; recovery без блокировок" "переключение web:catalog → web:helpdesk"
check "$(docker ps -aq --filter label=org.nulltrace.area=catalog | wc -l)" 0 "прежний исполнитель (область catalog) удалён"
check "$(docker exec "${be}" python -c 'from pathlib import Path; from nulltrace.web.socket_executor import SocketWebExecutor as E
e = E(socket_path=Path("/run/nulltrace-web/executor.sock")); print(e.available())')" True "новый backend — исполнитель области helpdesk"
check "$(docker exec "$(docker ps -q --filter label=org.nulltrace.area=helpdesk --filter label=org.nulltrace.area.role=executor)"   printenv WEB_EXECUTOR_STAND_ID)" helpdesk "исполнитель области helpdesk обслуживает стенд helpdesk"

if [ "${FAILS}" -ne 0 ]; then echo "WEB-MODE-CHECK: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "WEB-MODE-CHECK: ПРОЙДЕН"
