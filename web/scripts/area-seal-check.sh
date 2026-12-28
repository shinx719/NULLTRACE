#!/usr/bin/env bash
# Печать области area-seal/1 на настоящем пути (T-028 §28.7.14, GATE-I02): backend → web-executor → web-zap → gate →
# стенд, наблюдатель и `area-check.sh seal` на хосте Docker. Запуск из корня worktree v0.2.0 (sudo, если docker требует
# root); предварительно собран образ nulltrace-zap:v02dev. Порты 28000/28080 должны быть свободны.
#   bash web/scripts/area-seal-check.sh
#
#   S1 печать → COMPLETED; повторный seal — без изменений; до печати — RUNNING, область не передаётся (arm — отказ);
#   S2 печати нет — через S_seal отказ (AREA_CHANGED), поздний seal невозможен;
#   S3 печать прежнего задания (S1) — отказ; иной run_id и истёкшая печать — отказ;
#   S4 отмена во время ожидания — CANCELLED, поздний seal невозможен;
#   S5 изменение с возвратом (pause/unpause стенда) — отказ seal (area-event);
#   S6 потеря наблюдения (SIGKILL наблюдателя) — отказ seal (observation-lost);
#   S7 перезапуск backend во время ожидания — нет COMPLETED;
#   S8 перезапуск исполнителя во время ожидания — нет COMPLETED;
#   S9 обращение к /healthz через проверяемый путь (web-zap → gate → стенд) учитывается, штатный healthcheck — нет.
# Посторонний участник stand-net — web-mode-check.sh (4d); подмена стенда — gate-e2e-check.sh (E2); каждое поле
# привязки по отдельности — web/executor/tests/test_seal.py; конец потока событий (перезапуск демона) —
# web/scripts/test_area_seal.py (настоящий демон не перезапускается: на узле есть чужие контейнеры).
# Коды: 0 — все ожидания выполнены; 1 — провал. Область и стек удаляются при выходе.
set -uo pipefail
cd "$(dirname "$0")/../.."
API="http://127.0.0.1:28000"
AC=(bash web/scripts/area-check.sh)
DC=(bash scripts/v02dev/dc.sh)
BE=nulltrace-v02dev-backend-1
FAILS=0
TMPD="$(mktemp -d)"
SEAL=web/.attest-v02dev/catalog.seal.json
source web/scripts/web-mode-lib.sh

cleanup() {
  V02DEV_WEB=catalog "${DC[@]}" down --remove-orphans >/dev/null 2>&1
  "${AC[@]}" down catalog >/dev/null 2>&1
  rm -rf "${TMPD}"
}
trap cleanup EXIT

role() { docker ps -aq --filter "label=org.nulltrace.area=catalog" --filter "label=org.nulltrace.area.role=$1" | head -n 1; }
pending() {  # привязка ожидаемой печати (JSON) или null
  docker exec -i "$(role executor)" python3 - 2>/dev/null <<'PY' || echo error
import json, socket
s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect("/run/nulltrace-web/executor.sock")
s.sendall(b'{"v":2,"op":"seal_pending"}\n')
print(json.dumps(json.loads(s.makefile("rb").readline())["pending"]))
PY
}
await() {  # аудит → BIND: привязка; ожидание фазы печати до 30 с
  local i; for i in $(seq 1 60); do BIND="$(pending)"; [[ "${BIND}" == *"$1"* ]] && return 0; sleep 0.5; done; return 1
}
launch() {  # новый аудит до фазы ожидания печати → A
  A="$(new_audit "${T}")"; arm_audit "${A}" || { fail "arm"; return 1; }
  call POST "/v1/audits/${A}/start" >/dev/null
  await "${A}" || { fail "задание не дошло до ожидания печати"; diag catalog; return 1; }
}
publish() {  # запись файла печати в обход seal (как подмена на хосте): привязка (stdin), сдвиг времени, с
  python3 - "$1" "${SEAL}" <<PY
import json, os, sys, time
sys.path.insert(0, "web/core/src")
from nulltrace_webcore.seal import build_seal, parse_binding
now = int(time.time()) - int(sys.argv[1])
raw = build_seal(parse_binding(json.loads('''$2''')), reason=None, observed_from_ms=(now - 60) * 1000,
                 observed_to_ms=now * 1000, issued_at=now)
open(sys.argv[2] + ".tmp", "wb").write(raw); os.replace(sys.argv[2] + ".tmp", sys.argv[2])
PY
}
seal_why() { grep -oE 'ОТКАЗ seal \(catalog\): [^—]*' "${TMPD}/seal" | head -n 1; }
refused() {  # подпись — итог исполнителя без COMPLETED
  local st; st="$(wait_final "${A}" 30)"
  check "$(backend_result "${A}")" "FAILED/AREA_CHANGED 1/1" "$1: исполнитель отказал (аудит: ${st})"
}

echo "## 0. Область catalog и стек v02dev в режиме web"
"${AC[@]}" build >/dev/null || { fail "сборка образов областей"; exit 1; }
"${AC[@]}" up catalog >/dev/null && "${AC[@]}" check catalog >/dev/null || { fail "область catalog не подтверждена"; exit 1; }
V02DEV_WEB=catalog "${DC[@]}" up --build --detach --wait >/dev/null 2>&1 || { fail "стек v02dev в режиме web"; exit 1; }
T="$(approved_target home)" || { fail "approve (home)"; exit 1; }

echo "## S1. Действительная печать"
if launch; then
  A1="${A}"
  check "$(audit_state "${A}")" "RUNNING None" "S1 до печати: аудит RUNNING"
  check "$(backend_result "${A}")" "" "S1 до печати: предварительный результат не опубликован"
  "${AC[@]}" arm catalog execute "$(python3 -c 'import uuid; print(uuid.uuid4())')" "sha256:$(printf '0%.0s' {1..64})" >"${TMPD}/arm" 2>&1
  check "$? $(grep -c 'прогон ждёт печати' "${TMPD}/arm")" "2 1" "S1 область не передаётся следующему заданию: arm — отказ"
  t0="${SECONDS}"; seal_audit "${A}"; check "$?" 0 "S1 seal: $(tail -n 1 "${TMPD}/seal") — $((SECONDS - t0)) с"
  check "$(wait_final "${A}")" "COMPLETED None" "S1 аудит: COMPLETED после печати (T-029)"
  check "$(backend_result "${A}")" "COMPLETED/None 1/1" "S1 исполнитель: COMPLETED по печати"
  sum="$(sha256sum "${SEAL}")"; seal_audit "${A}"; check "$?" 0 "S1 повторный seal — код 0"
  check "$(sha256sum "${SEAL}")" "${sum}" "S1 повторный seal файл не меняет"
  OLD="$(cat "${SEAL}")"
fi

echo "## S2. Печати нет (S_seal = 120 с)"
if launch; then
  t0="${SECONDS}"; st="$(wait_final "${A}" 150)"; dt=$((SECONDS - t0))
  check "$(backend_result "${A}")" "FAILED/AREA_CHANGED 1/1" "S2 исполнитель: отказ через ${dt} с (аудит: ${st})"
  [ "${dt}" -ge 105 ] && [ "${dt}" -le 135 ] && ok "S2 срок S_seal соблюдён" || fail "S2 срок: ${dt} с"
  seal_audit "${A}"; check "$?" 2 "S2 поздний seal — нечего печатать"
  check "$(backend_result "${A}")" "FAILED/AREA_CHANGED 1/1" "S2 поздний seal итог не изменил"
fi

echo "## S3. Чужая, несовпадающая и истёкшая печать"
if launch; then printf '%s\n' "${OLD}" >"${SEAL}.tmp"; mv -f "${SEAL}.tmp" "${SEAL}"; refused "S3 печать прежнего задания ${A1}"; fi
if launch; then
  publish 0 "$(python3 -c 'import json,sys,uuid; d=json.loads(sys.argv[1]); d["run_id"]=str(uuid.uuid4()); print(json.dumps(d))' "${BIND}")"
  refused "S3 иной run_id"
fi
if launch; then publish 121 "${BIND}"; refused "S3 истёкшая печать"; fi

echo "## S4. Отмена во время ожидания"
if launch; then
  check "$(call POST "/v1/audits/${A}/cancel")" 202 "S4 cancel"
  check "$(wait_final "${A}")" "CANCELLED None" "S4 аудит остановлен"
  publish 0 "${BIND}"; seal_audit "${A}"; check "$?" 1 "S4 seal: файл печати есть, исполнителем не принят — отказ"
  check "$(audit_state "${A}") $(backend_result "${A}")" "CANCELLED None STOPPED/None 1/1" "S4 поздняя печать итог не изменила"
fi

echo "## S5. Изменение области с возвратом"
if launch; then
  docker pause "$(role stand)" >/dev/null && docker unpause "$(role stand)" >/dev/null || fail "S5 pause/unpause"
  seal_audit "${A}"; check "$? $(seal_why)" "1 ОТКАЗ seal (catalog): area-event " "S5 seal: изменение обнаружено, хотя состояние прежнее"
  refused "S5"
fi
"${AC[@]}" check catalog >/dev/null && ok "S5 новый check" || fail "S5 новый check"

echo "## S6. Потеря непрерывности наблюдения"
if launch; then
  pkill -KILL -f "area_seal\.py watch $(pwd)/web/\.attest-v02dev/catalog\.json" && ok "S6 наблюдатель убит" || fail "S6 наблюдатель не найден"
  seal_audit "${A}"; check "$? $(seal_why)" "1 ОТКАЗ seal (catalog): observation-lost " "S6 seal: наблюдение не доказано"
  refused "S6"
fi
"${AC[@]}" check catalog >/dev/null && ok "S6 новый check" || fail "S6 новый check"

echo "## S7. Перезапуск backend во время ожидания"
if launch; then
  docker restart "${BE}" >/dev/null
  for _ in $(seq 1 60); do [ "$(curl -s -o /dev/null -w '%{http_code}' "${API}/health")" = 200 ] && break; sleep 1; done
  seal_audit "${A}"; check "$?" 2 "S7 после перезапуска печатать нечего"
  check "$(audit_state "${A}")" "FAILED AUDIT_INTERRUPTED" "S7 аудит прерван, не COMPLETED"
fi

echo "## S8. Перезапуск исполнителя во время ожидания"
if launch; then
  docker kill -s KILL "$(role executor)" >/dev/null; docker start "$(role executor)" >/dev/null; sleep 2
  publish 0 "${BIND}"
  seal_audit "${A}"; rc=$?
  [ "${rc}" -ne 0 ] && ok "S8 seal новому экземпляру — отказ (код ${rc})" || fail "S8 seal принят"
  [[ "$(backend_result "${A}")" != COMPLETED* ]] && ok "S8 нет COMPLETED (аудит: $(audit_state "${A}"))" || fail "S8 COMPLETED"
fi
docker rm -f "$(role executor)" "$(role zap)" "$(role gate)" >/dev/null 2>&1
"${AC[@]}" up catalog >/dev/null && "${AC[@]}" check catalog >/dev/null && ok "S8 область восстановлена" || fail "S8 восстановление"
check "$(wait_final "${A}" 60)" "FAILED AUDIT_INTERRUPTED" "S8 аудит прерван"

echo "## S9. /healthz через проверяемый путь"
gp() { docker exec -i -e GATE_CTL=10.231.40.35 "$(role executor)" python3 - "$@" <web/scripts/gate_probe.py 2>/dev/null || true; }
boot="$(gp state | python3 -c 'import json,sys; print(json.load(sys.stdin)["boot"])')"
mac="$(docker inspect "$(role stand)" --format '{{range .NetworkSettings.Networks}}{{.MacAddress}}{{end}}')"
gp upstream 10.231.40.3 10.231.40.4 >/dev/null
h0="$(hits catalog)"
sleep 12  # не меньше одного штатного healthcheck стенда
check "$(hits catalog)" "${h0}" "S9 штатный healthcheck не считается"
run="seal-hz-$$"
gp begin "${run}" 10.231.40.18:8080 "${boot}" "${mac}" >/dev/null
out="$(gp fetch "${run}" 1 10.231.40.3 10.231.40.18 8080 /healthz token)"; gp end "${run}" "${boot}" >/dev/null
[[ "${out}" == *'"codes": [200]'* ]] && ok "S9 /healthz через web-zap и gate — 200" || fail "S9 fetch: ${out}"
wait_hits catalog "$((h0 + 1))"
check "$(hits catalog)" "$((h0 + 1))" "S9 обращение к /healthz через проверяемый путь учтено"

if [ "${FAILS}" -ne 0 ]; then echo "AREA-SEAL-CHECK: ПРОВАЛ (${FAILS})"; exit 1; fi
echo "AREA-SEAL-CHECK: ПРОЙДЕН"
