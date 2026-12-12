#!/usr/bin/env bash
# T-028 exp15: изолированная сетевая проверка службы gate (web/gate, образ nulltrace-gate:v02dev).
# Только изолированная среда: основная топология области, area-ticket/1, executor и Compose не меняются.
# Три сети Docker internal с фиксированными подсетями проверки (§28.7.1):
#   zap-net  10.231.32.0/28 = {web-zap .6, gate .5}
#   stand-net 10.231.33.0/28 = {gate .5, стенд retry.py .10:8080}
#   ctl-net  10.231.34.0/28 = {эмулятор исполнителя .7, gate .5}
# gate слушает 10.231.32.5:3128 и 10.231.34.5:3129; GATE_TARGET = 10.231.33.10:8080; D_gate = 6 с, B_gate = 16 МиБ.
# Исполнитель: управление — gatectl.py в контейнере на ctl-net (ключ — временный файл); запросы — curl внутри ZAP
# через прокси ZAP (как в E24/E25). Независимые счётчики: журнал стенда (по запросам), учёт gate, /proc/net/tcp gate.
# Запуск на хосте Docker: bash docs/research/evidence/T-028-zexp/exp15.sh > out15.txt
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
L=org.nulltrace.test=t028-exp15
NZ=nt-t028-e15-zap
NS=nt-t028-e15-stand
NC=nt-t028-e15-ctl
SIP=10.231.33.10
SRV="$SIP:8080"
GZ=10.231.32.5
GS=10.231.33.5
GC=10.231.34.5
D="$(mktemp -d)"; chmod 755 "$D"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$D/gate_key"
head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 40 > "$D/zap_key"
chmod 644 "$D/gate_key" "$D/zap_key"
cp "$HERE/retry.py" "$D/srv.py"; cp "$HERE/gatectl.py" "$D/gatectl.py"; chmod 644 "$D/srv.py" "$D/gatectl.py"
FAILS=0
cleanup() {
  docker rm -f t028-e15-zap t028-e15-srv t028-e15-gate t028-e15-exec >/dev/null 2>&1
  docker network rm "$NZ" "$NS" "$NC" >/dev/null 2>&1; rm -rf "$D"
  echo "left: containers=$(docker ps -aq --filter "label=$L" | wc -l) networks=$(docker network ls -q --filter "name=nt-t028-e15" | wc -l)"
}
trap cleanup EXIT
check() {  # check <подпись> <ожидаемое> <фактическое>
  if [ "$2" = "$3" ]; then echo "PASS $1: $3"; else echo "FAIL $1: ожидалось [$2], получено [$3]"; FAILS=$((FAILS + 1)); fi
}
HARD=(--read-only --cap-drop ALL --security-opt no-new-privileges)
for spec in "$NZ 10.231.32.0/28" "$NS 10.231.33.0/28" "$NC 10.231.34.0/28"; do
  set -- $spec
  docker network create --internal --label "$L" --opt com.docker.network.enable_ipv6=false --subnet "$2" "$1" >/dev/null || exit 1
done

# --- участники ---
# --no-healthcheck: проверка здоровья образа стенда (/healthz изнутри контейнера) не входит в счёт запросов стенда
docker run -d --label "$L" --name t028-e15-srv --network "$NS" --ip "$SIP" "${HARD[@]}" --no-healthcheck \
  -v "$D/srv.py:/srv.py:ro" --entrypoint python3 nulltrace-stand-negative:v02dev -u /srv.py >/dev/null
for _ in $(seq 1 50); do docker logs t028-e15-srv 2>&1 | grep -q '^ready' && break; sleep 0.1; done
gate_run() {
  docker rm -f t028-e15-gate >/dev/null 2>&1
  docker create --label "$L" --name t028-e15-gate --network "$NZ" --ip "$GZ" "${HARD[@]}" --memory 128m --pids-limit 128 \
    -e GATE_TARGET="$SRV" -e GATE_PROXY_LISTEN="$GZ:3128" -e GATE_CTL_LISTEN="$GC:3129" \
    -v "$D/gate_key:/run/secrets/gate_key:ro" nulltrace-gate:v02dev >/dev/null
  docker network connect --ip "$GS" "$NS" t028-e15-gate
  docker network connect --ip "$GC" "$NC" t028-e15-gate
  docker start t028-e15-gate >/dev/null
  for _ in $(seq 1 50); do docker logs t028-e15-gate 2>/dev/null | grep -q '"ev": "ready"' && break; sleep 0.1; done
}
gate_run
docker run -d --label "$L" --name t028-e15-exec --network "$NC" --ip 10.231.34.7 "${HARD[@]}" \
  -v "$D/gatectl.py:/w/gatectl.py:ro" -v "$D/gate_key:/run/secrets/gate_key:ro" \
  -v "$ROOT/web/gate/src:/src/gate/src:ro" -v "$ROOT/web/core/src:/src/core/src:ro" \
  --entrypoint sleep nulltrace-stand-negative:v02dev infinity >/dev/null
docker run -d --label "$L" --name t028-e15-zap --network "$NZ" --ip 10.231.32.6 "${HARD[@]}" \
  --memory 2g --pids-limit 256 -e ZAP_HEAP=1024m --tmpfs /home/zap:size=256m,uid=1000,gid=1000 --tmpfs /tmp:size=64m \
  -v "$D/zap_key:/run/secrets/zap_api_key:ro" nulltrace-zap:v02dev >/dev/null
for _ in $(seq 1 90); do docker exec t028-e15-zap curl -s -o /dev/null -f http://127.0.0.1:8090/ && break; sleep 2; done
api() { docker exec t028-e15-zap sh -c "curl -s -H \"X-ZAP-API-Key: \$(cat /run/secrets/zap_api_key)\" 'http://127.0.0.1:8090/JSON/$1'"; }
api "network/action/setHttpProxy/?host=$GZ&port=3128" >/dev/null
api 'network/action/setHttpProxyEnabled/?enabled=true' >/dev/null
ctl() { docker exec t028-e15-exec python3 -I /w/gatectl.py "$@"; }
srvn() { docker logs t028-e15-srv 2>&1 | grep -c " $1\$"; }
zapreq() {  # zapreq <токен> <метод> <путь> [-m срок] → код ответа ZAP исполнителю
  local h=""; [ "$2" = HEAD ] && h="-I"
  docker exec t028-e15-zap curl -s -o /dev/null $h -m "${4:-12}" -w '%{http_code}' -x http://127.0.0.1:8090 \
    -H "X-NT-Permit: $1" "http://$SRV$3"
}
field() { python3 -c "import json,sys; print(json.loads(sys.stdin.read())['$1'])"; }
STAND_MAC=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NS\").MacAddress}}" t028-e15-srv)

echo "## 1. Запуск, boot двумя путями (AG-04), конфигурация контейнера"
BOOT_LOG=$(docker logs t028-e15-gate 2>/dev/null | head -1 | field boot)
BOOT_API=$(ctl state | field boot)
check "первая строка журнала — ready с boot; /v1/state.boot совпадает" "$BOOT_LOG" "$BOOT_API"
check "пользователь gate" "10031:10030" "$(docker inspect -f '{{.Config.User}}' t028-e15-gate)"
check "read-only, cap_drop ALL" "true [ALL]" "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}}' t028-e15-gate)"
check "порты на хосте" "map[]" "$(docker inspect -f '{{.NetworkSettings.Ports}}' t028-e15-gate)"
listen_now() { docker exec t028-e15-gate python3 -c '
import socket, struct
out = []
for ln in open("/proc/net/tcp").read().splitlines()[1:]:
    x = ln.split()
    if x[3] == "0A":
        ip, port = x[1].split(":")
        out.append("%s:%d" % (socket.inet_ntoa(struct.pack("<I", int(ip, 16))), int(port, 16)))
print(" ".join(sorted(out)))'; }
# 127.0.0.11 — встроенный DNS Docker (пользовательские сети): слушает в пространстве контейнера, не процесс gate.
gate_listen() { listen_now | tr ' ' '\n' | grep -v '^127\.0\.0\.11:' | tr '\n' ' ' | sed 's/ $//'; }
echo "  все слушающие сокеты в сетевом пространстве gate: $(listen_now)"
check "слушающие сокеты gate до прогона (DRAINING; кроме DNS Docker 127.0.0.11)" "$GC:3129" "$(gate_listen)"

echo "## 2. Нет маршрута или соединения (§28.7.1): ZAP → стенд, ZAP → ctl-net, стенд → gate"
probe() { docker exec "$1" python3 -c "
import socket, sys
s = socket.socket(); s.settimeout(2)
try:
    s.connect(('$2', $3)); print('connected')
except OSError as e:
    print('no-connect')"; }
check "ZAP → стенд $SRV" "no-route" "$(docker exec t028-e15-zap sh -c "curl -s -m 3 -o /dev/null -w '%{http_code}' --noproxy '*' http://$SRV/ok" | sed 's/^000$/no-route/')"
check "ZAP → gate ctl $GC:3129" "no-route" "$(docker exec t028-e15-zap sh -c "curl -s -m 3 -o /dev/null -w '%{http_code}' --noproxy '*' http://$GC:3129/v1/state" | sed 's/^000$/no-route/')"
check "стенд → gate zap-net:3128" "no-connect" "$(probe t028-e15-srv "$GZ" 3128)"
check "стенд → gate ctl-net:3129" "no-connect" "$(probe t028-e15-srv "$GC" 3129)"
check "стенд → gate stand-net:3129 (не слушает)" "no-connect" "$(probe t028-e15-srv "$GS" 3129)"

echo "## 3. Аутентификация управления"
check "без ключа / неверный ключ" "401 401" "$(ctl auth)"
check "auth_failures" "2" "$(ctl state | field auth_failures)"
check "run/begin с иной целью" "409 None target-mismatch" "$(ctl begin e15 10.231.33.11:8080)"
check "run/begin" "200 1 None" "$(ctl begin e15 "$SRV")"
check "слушающие сокеты gate в прогоне (ACCEPTING)" "$GZ:3128 $GC:3129" "$(gate_listen)"

case_o1() {  # case_o1 <шаг> <путь> <метод> <ожидаемый код ZAP> <ожидаемая цепочка> <подпись>
  local out tok pid code; out=$(ctl permit e15 "$1" "$3" "$2"); read -r tok pid rep <<<"$out"
  check "$6: повтор permit с тем же op_id" "replay-same" "$rep"
  code=$(zapreq "$tok" "$3" "$2")
  check "$6: код ZAP исполнителю" "$4" "$code"
  check "$6: стенд — запросов" "1" "$(srvn "$2")"
  check "$6: учёт gate" "$5" "$(ctl chain e15 "$pid" | grep -E '^ev=upstream-(response|closed|connect-failed)' | tr '\n' ';')"
  local rep2; rep2=$(zapreq "$tok" "$3" "$2")
  check "$6: повтор токена — отказ без обращения" "403 1" "$rep2 $(srvn "$2")"
}
echo "## 4. О1 и peer_mac (AG-06)"
case_o1 0 /s0/ok GET 200 "ev=upstream-response status=200 framing=length:2;ev=upstream-closed why=complete complete=True;" "О1 GET Content-Length"
check "peer_mac = MAC стенда (docker inspect)" "$STAND_MAC" "$(ctl chain e15 p1 | grep '^ev=upstream-connect ' | sed 's/.*peer_mac=//')"
case_o1 1 /s1/chok GET 200 "ev=upstream-response status=200 framing=chunked;ev=upstream-closed why=complete complete=True;" "О1 chunked"
case_o1 2 /s2/headhold HEAD 200 "ev=upstream-response status=200 framing=none;ev=upstream-closed why=complete complete=True;" "О1 HEAD, стенд удерживает соединение"
sleep 0.5
check "после HEAD с удержанием: сокеты gate к стенду" "0" "$(ctl state | field upstream_sockets)"

echo "## 5. Одноразовость: 8 параллельных запросов ZAP с одним токеном"
read -r tok pid _ <<<"$(ctl permit e15 3 GET /s3/ok)"
for i in $(seq 1 8); do (zapreq "$tok" GET /s3/ok > "$D/par.$i") & done; wait
check "коды (200 — ровно один)" "1" "$(cat "$D"/par.* | grep -o 200 | wc -l)"
check "стенд — запросов" "1" "$(srvn /s3/ok)"

echo "## 6. Точное сопоставление: HEAD по разрешению GET, иной путь"
read -r tok pid _ <<<"$(ctl permit e15 4 GET /s4/ok)"
check "HEAD по разрешению GET" "403" "$(zapreq "$tok" HEAD /s4/ok)"
check "затем верный GET — разрешение израсходовано" "403" "$(zapreq "$tok" GET /s4/ok)"
read -r tok pid _ <<<"$(ctl permit e15 5 GET /s5/ok)"
check "иной путь" "403" "$(zapreq "$tok" GET /s5/other)"
check "стенд — запросов (4, 5)" "0 0 0" "$(srvn /s4/ok) $(srvn /s5/ok) $(srvn /s5/other)"
check "без токена" "403" "$(zapreq "" GET /s5/ok)"

echo "## 7. О3/О4 через ZAP: обрывы, неполная разметка, срок D_gate"
case_o1 6 /s6/clfin GET 200 "ev=upstream-response status=200 framing=length:100;ev=upstream-closed why=upstream-fin complete=False;" "О4 FIN посреди Content-Length (ZAP 200)"
case_o1 7 /s7/chfin GET 200 "ev=upstream-response status=200 framing=chunked;ev=upstream-closed why=upstream-fin complete=False;" "О4 FIN посреди chunked (ZAP 200)"
case_o1 8 /s8/closefin GET 200 "ev=upstream-response status=200 framing=ambiguous:until-close;ev=upstream-closed why=upstream-fin complete=False;" "О4 ответ до закрытия"
case_o1 9 /s9/partial GET 502 "ev=upstream-response status=200 framing=length:100;ev=upstream-closed why=upstream-reset complete=False;" "О4 RST посреди тела"
case_o1 10 /s10/reset GET 502 "ev=upstream-closed why=upstream-reset complete=False synthetic=502;" "О3 RST до ответа"
case_o1 11 /s11/close GET 502 "ev=upstream-closed why=upstream-fin complete=False synthetic=502;" "О3 FIN до ответа"
case_o1 12 /s12/cldrip GET 502 "ev=upstream-response status=200 framing=length:12;ev=upstream-closed why=deadline complete=False;" "О4 медленное тело, срок D_gate"

echo "## 8. Завершение прогона, полный учёт страницами по 3"
check "run/end" "200 CLOSED 0" "$(ctl end e15)"
V=$(ctl verify e15)
echo "  $V"
check "целостность учёта и итог" "problems=[] outcome=COMPLETED" "$(echo "$V" | grep -o 'problems=.*')"
check "допуски = соединения (s0–s3, s6–s12)" "admits=11 connects=11 connect_failed=0" "$(echo "$V" | grep -o 'admits=[0-9]* connects=[0-9]* connect_failed=[0-9]*')"
ST=$(ctl state)
check "после CLOSED: active, permits_open, upstream_sockets" "0 0 0" "$(echo "$ST" | field active) $(echo "$ST" | field permits_open) $(echo "$ST" | field upstream_sockets)"
echo "  стенд, соединения с запросом по путям: $(docker logs t028-e15-srv 2>&1 | grep '^conn ' | awk '{print $3}' | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
check "стенд — всего соединений с запросом (11 допусков)" "11" "$(docker logs t028-e15-srv 2>&1 | grep -c '^conn ')"

echo "## 9. О2: стенд остановлен"
check "run/begin e15b" "200 1 None" "$(ctl begin e15b "$SRV")"
docker stop -t 1 t028-e15-srv >/dev/null
read -r tok pid _ <<<"$(ctl permit e15b 0 GET /b0/ok)"
check "код ZAP" "502" "$(zapreq "$tok" GET /b0/ok)"
check "учёт gate" "ev=upstream-connect-failed synthetic=502 cls=timeout;" "$(ctl chain e15b "$pid" | grep -E '^ev=upstream-(closed|connect)' | tr '\n' ';' | sed 's/cls=unreachable/cls=timeout/')"
check "run/end, учёт" "200 CLOSED 0" "$(ctl end e15b)"
check "учёт e15b" "problems=[] outcome=COMPLETED" "$(ctl verify e15b | grep -o 'problems=.*')"

echo "## 10. Перезапуск gate: новый boot, прежний учёт недоступен, прежний токен — без соединения"
read -r tok pid _ <<<"$(ctl begin e15c "$SRV" >/dev/null; ctl permit e15c 0 GET /c0/ok)"
OLD=$(ctl state | field boot)
docker restart -t 2 t028-e15-gate >/dev/null
for _ in $(seq 1 50); do ctl state >/dev/null 2>&1 && break; sleep 0.1; done
NEW=$(ctl state | field boot)
check "boot сменился" "changed" "$([ "$OLD" != "$NEW" ] && [ -n "$NEW" ] && echo changed || echo same)"
check "boot в журнале после перезапуска = /v1/state" "$NEW" "$(docker logs t028-e15-gate 2>/dev/null | grep '"ev": "ready"' | tail -1 | field boot)"
check "RestartCount (docker restart — счётчик не растёт, StartedAt меняется)" "0" "$(docker inspect -f '{{.RestartCount}}' t028-e15-gate)"
check "учёт прежнего прогона" "404 run-unknown" "$(ctl ledger-code e15c)"
docker start t028-e15-srv >/dev/null
for _ in $(seq 1 50); do docker logs t028-e15-srv 2>&1 | grep -q '^ready' && break; sleep 0.1; done
echo "  прежний токен до run/begin (DRAINING, gate не слушает 3128): ZAP = $(zapreq "$tok" GET /c0/ok)"
check "run/begin e15d" "200 1 None" "$(ctl begin e15d "$SRV")"
check "прежний токен после перезапуска" "403" "$(zapreq "$tok" GET /c0/ok)"
check "стенд — запросов" "0" "$(srvn /c0/ok)"

echo "## 11. Журнал gate без токенов, ключа и тел"
LOGS=$(docker logs t028-e15-gate 2>&1)
check "токен/ключ/тело в журнале" "0" "$(printf '%s' "$LOGS" | grep -c -e "$tok" -e "$(cat "$D/gate_key")" -e 'hello')"
check "строк журнала, кроме ready (события учёта не журналируются)" "0" "$(printf '%s\n' "$LOGS" | grep '"ev"' | grep -vc '"ev": "ready"')"

echo "## Итог: FAIL = $FAILS"
