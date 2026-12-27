#!/usr/bin/env bash
# T-028 §28.7 (интеграция gate в область): негативы интеграции на настоящих gate, web-zap и стенде области catalog
# (негативный стенд web/areas/negative/catalog.yaml). Запуск на хосте Docker из корня репозитория (root или группа
# docker), только после `area-check.sh build`; не параллельно с другими проверками областей.
#   bash web/scripts/gate-integration-check.sh
#
# Управление gate — web/scripts/gate_probe.py внутри исполнителя (ключи gate_key и zap_api_key контейнер не покидают).
# Независимый счёт обращений к стенду — журнал стенда (docker logs): строки `request-begin` и `request` (кроме
# штатного healthcheck и /products — для /products обращение уже учтено строкой request-begin). Учёт gate — /v1/ledger.
# Покрытие:
#   N1 одно разрешение — не более одного обращения при обрыве стендом до ответа (RST): прежде ZAP повторял запрос
#      (Q21, 4 обращения); повтор тем же токеном gate отклонил бы — счёт стенда и учёт: ровно одно;
#   N2 run/begin: повтор тем же op_id для OPEN, другой op_id и другой прогон — отказ; повтор после CLOSED — тот же
#      ответ, слушатель 3128 не открывается;
#   N3 неверные путь, метод; нет токена; два токена (через web-zap); неверный Host и кадрирование (TE, CL с телом,
#      CL+TE, два CL) — напрямую в gate:3128 из исполнителя (ZAP заменяет Host по URL и нормализует кадрирование) —
#      без обращений к стенду; положительный контроль того же пути (ok) — одно обращение;
#   N4 run/end во время ACTIVE (медленный ответ стенда): обмен завершается, затем CLOSED и quiesced; новых
#      разрешений и соединений нет, 3128 закрыт (DRAINING);
#   N5 потеря ctl-net исполнителем: run/end не подтверждён (нет ложного CLOSED/COMPLETED); после восстановления —
#      тот же op_id закрывает прогон;
#   N6 замена контейнера стенда с сохранением IP: gate отклоняет соединение до отправки (peer-mac, GATE-I02), стенд
#      запроса не получает; verify отказывает;
#   N7 SIGKILL gate: новый boot, прежний прогон не доказан (UNPROVEN), verify отказывает.
# Сквозные проверки через backend и настоящий исполнитель (квота, /proc, занятый слушатель, поздний ответ,
# перезапуск gate до run/begin, ctl-net, SIGKILL, замена стенда) — web/scripts/gate-e2e-check.sh; классификация
# О1–О6 исполнителем — web/executor/tests/test_egress.py.
set -uo pipefail
cd "$(dirname "$0")/../.."
AC=(bash web/scripts/area-check.sh)
NEG=web/areas/negative/catalog.yaml
PROJECT=nulltrace-v02dev-area-catalog
FAILS=0
TAG="gic$$"

ok() { echo "OK:   $*"; }
fail() { echo "FAIL: $*"; FAILS=$((FAILS + 1)); }
check() {  # фактическое, ожидаемое (фрагмент), описание
  if [[ "$1" == *"$2"* ]]; then ok "$3"; else fail "$3 — ${1:-нет ответа} (ожидалось: $2)"; fi
}
area_up() {  # NEG_PRODUCTS [NEG_MARKER]
  NEG_PRODUCTS="$1" NEG_MARKER="${2:-}" AREA_OVERRIDES="${NEG}" "${AC[@]}" up catalog >/dev/null 2>&1
}
load() {  # адреса и имена участников (area_inspect inspect)
  local md
  md="$(python3 web/tools/stand_manifest.py digest web/stands/catalog/manifest.json)"
  read -r EX ZP GW SD ST_IP GW_ST GW_ZAP GW_CTL EX_ZAP EX_CTL ZAP_IP ST_MAC < <(
    python3 web/scripts/area_inspect.py inspect "${PROJECT}" catalog "${md}" 2>/dev/null | python3 -c 'import json,sys
d=json.load(sys.stdin); p={x["role"]: x for x in d["participants"]}
mac=[e["MacAddress"] for e in p["stand"]["endpoints"].values()]
print(p["executor"]["name"], p["zap"]["name"], p["gate"]["name"], p["stand"]["name"], p["stand"]["ips"]["stand-net"],
      p["gate"]["ips"]["stand-net"], p["gate"]["ips"]["zap-net"], p["gate"]["ips"]["ctl-net"],
      p["executor"]["ips"]["zap-net"], p["executor"]["ips"]["ctl-net"], p["zap"]["ips"]["zap-net"], mac[0])')
  BOOT="$(gp state | python3 -c 'import json,sys; print(json.load(sys.stdin).get("boot", "-"))' 2>/dev/null || echo -)"
}
gp() { docker exec -i -e "GATE_CTL=${GW_CTL}" "${EX}" python3 - "$@" <web/scripts/gate_probe.py 2>/dev/null || true; }
STAND_HC='request GET /healthz 200 src=127.0.0.1'  # штатный healthcheck стенда — единственное исключение
hits() {  # физические обращения к стенду по его журналу
  docker logs "${SD}" 2>&1 | grep -E '^(request-begin |request )' | grep -vE '^request [A-Z]+ /products ' \
    | grep -vcxF "${STAND_HC}" || true
}
listeners() {  # DRAINING|OPEN
  docker exec "${GW}" python3 -c 'for f in ("net/tcp", "net/tcp6"):
    print("== " + f)
    print(open("/proc/" + f).read(), end="")' 2>/dev/null \
    | python3 web/scripts/area_inspect.py listeners "$1" "${GW_CTL}" "${GW_ZAP}" || true
}
field() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {"d": d}))' "$1" 2>/dev/null || echo -; }

echo "## 0. Область catalog с негативным стендом (RST на /products)"
area_up reset && "${AC[@]}" check catalog >/dev/null 2>&1 && ok "check: область с негативным стендом подтверждена" \
  || { fail "область catalog не подтверждена"; exit 1; }
load
echo "     gate ${GW_ZAP}:3128 / ${GW_CTL}:3129, стенд ${ST_IP} (${ST_MAC}), boot ${BOOT}"
gp upstream "${ZAP_IP}" "${GW_ZAP}" >/dev/null

echo "## N1. Повтор ZAP после RST стенда: одно разрешение — одно обращение"
R="${TAG}-n1"; h0="$(hits)"
check "$(gp begin "${R}" "${ST_IP}:8080" "${BOOT}" "${ST_MAC}")" '"rseq_begin": 1' "run/begin"
out="$(gp fetch "${R}" 1 "${ZAP_IP}" "${ST_IP}" 8080 /products token)"
echo "     ответ web-zap: $(field 'd["codes"]' <<<"${out}")"
check "$(gp end "${R}" "${BOOT}")" '"quiesced": true' "run/end, quiesced"
led="$(gp ledger "${R}" "${BOOT}")"
check "${led}" '"problems": []' "учёт полон"
check "$(field 'd["admits"]' <<<"${led}")" 1 "учёт: ровно один допуск (отказы повтора в учёте: $(field 'd["denies"] + d["deny_aggregates"]' <<<"${led}"))"
check "$(( $(hits) - h0 ))" 1 "стенд: ровно одно обращение (независимый счёт)"

echo "## Медленный стенд (ответ /products через 4 с)"
area_up slow || fail "стенд slow"
load

echo "## N2. run/begin: идемпотентность и отказы"
R="${TAG}-n2"; OP="$(python3 -c 'import uuid; print(uuid.uuid4())')"
b1="$(gp begin "${R}" "${ST_IP}:8080" "${BOOT}" "${ST_MAC}" "${OP}")"; b2="$(gp begin "${R}" "${ST_IP}:8080" "${BOOT}" "${ST_MAC}" "${OP}")"
check "${b2}" "${b1}" "повтор тем же op_id для OPEN — тот же ответ (${b1})"
check "$(gp begin "${R}" "${ST_IP}:8080" "${BOOT}" "${ST_MAC}" "$(python3 -c 'import uuid; print(uuid.uuid4())')")" '"status": 409' "тот же прогон, другой op_id — 409"
check "$(gp begin "${TAG}-other" "${ST_IP}:8080" "${BOOT}" "${ST_MAC}")" '"status": 409' "другой прогон при OPEN — 409"
check "$(listeners OPEN)" LISTENERS_OK "OPEN: слушают ctl:3129 и zap-net:3128"

echo "## N3. Неверные запросы и кадрирование — без обращений к стенду"
h0="$(hits)"; step=1
for mode in notoken twotokens badpath badmethod; do
  out="$(gp fetch "${R}" "${step}" "${ZAP_IP}" "${ST_IP}" 8080 / "${mode}")"
  c="$(field 'd["codes"][0]' <<<"${out}")"
  case "${c}" in 400|403) ok "${mode}: ${c}, разрешение $(field 'd["permit_state"]' <<<"${out}")" ;; *) fail "${mode}: ${out}" ;; esac
  step=$((step + 1))
done
for kind in badhost te cl clte cldup; do
  out="$(gp raw "${R}" "${step}" "${GW_ZAP}" "${ST_IP}" 8080 / "${kind}")"
  c="$(field 'd["codes"][0]' <<<"${out}")"
  case "${c}" in 400|403) ok "кадрирование ${kind}: ${c}, разрешение $(field 'd["permit_state"]' <<<"${out}")" ;; *) fail "кадрирование ${kind}: ${out}" ;; esac
  step=$((step + 1))
done
check "$(( $(hits) - h0 ))" 0 "стенд: обращений нет (независимый счёт)"
check "$(gp raw "${R}" "${step}" "${GW_ZAP}" "${ST_IP}" 8080 / ok)" '"codes": [200]' "положительный контроль напрямую в gate — 200"
step=$((step + 1))
check "$(( $(hits) - h0 ))" 1 "стенд: одно обращение после положительного контроля"

echo "## N4. run/end во время ACTIVE; после CLOSED — DRAINING"
h0="$(hits)"; bg="/tmp/${TAG}-fetch.json"
gp fetch "${R}" "${step}" "${ZAP_IP}" "${ST_IP}" 8080 /products token >"${bg}" &
fetch_pid=$!
for _ in $(seq 1 40); do [ "$(docker logs "${SD}" 2>&1 | grep -c '^request-begin GET /products')" -gt 0 ] && break; sleep 0.1; done
sleep 0.5
end="$(gp end "${R}" "${BOOT}")"
wait "${fetch_pid}"
check "${end}" '"quiesced": true' "run/end при ACTIVE — CLOSED и quiesced после завершения обмена ($(field 'd["seconds"]' <<<"${end}") с)"
check "$(cat "${bg}")" '"codes": [200]' "начатый обмен завершён ответом стенда"
rm -f "${bg}"
led="$(gp ledger "${R}" "${BOOT}")"
check "${led}" '"problems": []' "учёт полон"
check "$(gp permit "${R}" 99 GET /)" '"status": 409' "разрешение после CLOSED — отказ"
b3="$(gp begin "${R}" "${ST_IP}:8080" "${BOOT}" "${ST_MAC}" "${OP}")"
check "$(field '"%s %s %s" % (d["boot"], d["rseq_begin"], d["run_state"])' <<<"${b3}")" "${BOOT} 1 CLOSED" \
  "повтор run/begin тем же op_id после CLOSED — тот же rseq_begin, прогон не открыт заново"
check "$(listeners DRAINING)" LISTENERS_OK "DRAINING: 3128 закрыт, слушает только ctl:3129"
check "$(docker exec -i "${EX}" python3 /opt/nt-probe/probe.py tcp "${GW_ZAP}" 3128 2 </dev/null 2>/dev/null)" REFUSED \
  "соединение с gate:3128 после CLOSED — отказ"
check "$(gp fetch "${R}" 98 "${ZAP_IP}" "${ST_IP}" 8080 / notoken)" '"codes": [502]' "запрос через web-zap после CLOSED — 502"
check "$(( $(hits) - h0 ))" 1 "стенд: одно обращение за N4 (только начатый обмен)"

echo "## N5. Потеря ctl-net исполнителем"
R="${TAG}-n5"
check "$(gp begin "${R}" "${ST_IP}:8080" "${BOOT}" "${ST_MAC}")" '"rseq_begin": 1' "run/begin"
docker network disconnect "${PROJECT}_ctl-net" "${EX}"
check "$(gp end "${R}" "${BOOT}")" '"quiesced": false' "run/end без ctl-net — не подтверждён (нет ложного CLOSED)"
docker network connect --ip "${EX_CTL}" "${PROJECT}_ctl-net" "${EX}"
check "$(gp end "${R}" "${BOOT}")" '"quiesced": true' "после восстановления ctl-net — run/end тем же op_id, quiesced"

echo "## N6. Замена контейнера стенда с сохранением IP"
OLD_MAC="${ST_MAC}"
area_up slow "replaced-${TAG}" || fail "пересоздание стенда"
load
check "${ST_IP}" 10.231.40.18 "адрес стенда сохранён"
[ "${ST_MAC}" != "${OLD_MAC}" ] && ok "MAC стенда изменился (${OLD_MAC} → ${ST_MAC})" || fail "MAC стенда не изменился"
R="${TAG}-n6"
# GATE-I02: прогон открыт с MAC стенда из билета (прежний контейнер) — gate сверяет соседа соединения до отправки.
h0="$(hits)"
gp begin "${R}" "${ST_IP}:8080" "${BOOT}" "${OLD_MAC}" >/dev/null
check "$(gp fetch "${R}" 1 "${ZAP_IP}" "${ST_IP}" 8080 / token)" '"codes": [502]' "запрос к подменённому стенду — 502 gate (peer-mac)"
gp end "${R}" "${BOOT}" >/dev/null
led="$(gp ledger "${R}" "${BOOT}")"
check "$(field 'd["peer_macs"]' <<<"${led}")" "${ST_MAC}" "учёт: peer_mac — MAC нового контейнера"
check "$(field 'd["problems"]' <<<"${led}")" "[]" "учёт полон (критерии 1–9)"
check "$(field '"%s sent=%s" % (d["upstream_closed"], d["upstream_sent"])' <<<"${led}")" "['peer-mac'] sent=0" \
  "учёт: соединение закрыто gate по peer-mac, запрос стенду не отправлялся"
sleep 0.5; check "$(( $(hits) - h0 ))" 0 "независимый счёт стенда: ни одного HTTP-обращения"
check "$("${AC[@]}" verify catalog 2>&1; echo "rc=$?")" "rc=1" "verify после замены стенда — отказ (подтверждение аннулировано)"

echo "## N7. SIGKILL gate: новый boot, прежний прогон не доказан"
area_up slow "replaced-${TAG}"; "${AC[@]}" check catalog >/dev/null 2>&1 && ok "новая проверка" || fail "новая проверка"
load
R="${TAG}-n7"; OLD_BOOT="${BOOT}"
gp begin "${R}" "${ST_IP}:8080" "${BOOT}" "${ST_MAC}" >/dev/null
check "$(gp permit "${R}" 1 GET /)" '"state": "ISSUED"' "разрешение выдано"
docker kill -s KILL "${GW}" >/dev/null && docker start "${GW}" >/dev/null
sleep 1
st="$(gp state)"
[ "$(field 'd["boot"]' <<<"${st}")" != "${OLD_BOOT}" ] && ok "новый boot $(field 'd["boot"]' <<<"${st}")" || fail "boot не изменился"
check "$(field '"%s %s" % (d["run_state"], d["proxy_mode"])' <<<"${st}")" "None DRAINING" "новый gate: прогона нет, DRAINING"
check "$(gp end "${R}" "${OLD_BOOT}")" '"quiesced": false' "прежний прогон: run/end не подтверждён (UNPROVEN)"
check "$(gp ledger "${R}" "${OLD_BOOT}")" '"error"' "прежний прогон: учёта нет (UNPROVEN)"
check "$("${AC[@]}" verify catalog 2>&1; echo "rc=$?")" "rc=1" "verify после перезапуска gate — отказ"

echo "## Восстановление штатной области catalog"
"${AC[@]}" down catalog >/dev/null 2>&1; "${AC[@]}" up catalog >/dev/null 2>&1 && "${AC[@]}" check catalog >/dev/null 2>&1 \
  && ok "штатная область catalog подтверждена" || fail "штатная область catalog"

if [ "${FAILS}" -ne 0 ]; then echo "GATE-INTEGRATION-CHECK: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "GATE-INTEGRATION-CHECK: ПРОЙДЕН"
