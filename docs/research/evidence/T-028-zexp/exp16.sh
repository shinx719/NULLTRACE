#!/usr/bin/env bash
# T-028 exp16: точечная изолированная проверка checkpoint службы gate (GATE-S01…S03) через настоящий ZAP.
# Топология и правила — как exp15 (свои подсети и имена); стенд — extra.py.
# Только изолированная среда: основная топология области, area-ticket/1, executor и Compose не меняются.
# Три сети Docker internal с фиксированными подсетями проверки (§28.7.1):
#   zap-net  10.231.35.0/28 = {web-zap .6, gate .5}
#   stand-net 10.231.36.0/28 = {gate .5, стенд retry.py .10:8080}
#   ctl-net  10.231.37.0/28 = {эмулятор исполнителя .7, gate .5}
# gate слушает 10.231.35.5:3128 и 10.231.37.5:3129; GATE_TARGET = 10.231.36.10:8080; D_gate = 6 с, B_gate = 16 МиБ.
# Исполнитель: управление — gatectl.py в контейнере на ctl-net (ключ — временный файл); запросы — curl внутри ZAP
# через прокси ZAP (как в E24/E25). Независимые счётчики: журнал стенда (по запросам), учёт gate, /proc/net/tcp gate.
# Запуск на хосте Docker: bash docs/research/evidence/T-028-zexp/exp16.sh > out15.txt
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../../.." && pwd)"
L=org.nulltrace.test=t028-exp16
NZ=nt-t028-e16-zap
NS=nt-t028-e16-stand
NC=nt-t028-e16-ctl
SIP=10.231.36.10
SRV="$SIP:8080"
GZ=10.231.35.5
GS=10.231.36.5
GC=10.231.37.5
D="$(mktemp -d)"; chmod 755 "$D"
head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$D/gate_key"
head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 40 > "$D/zap_key"
chmod 644 "$D/gate_key" "$D/zap_key"
cp "$HERE/extra.py" "$D/srv.py"; cp "$HERE/gatectl.py" "$D/gatectl.py"; chmod 644 "$D/srv.py" "$D/gatectl.py"
FAILS=0
cleanup() {
  docker rm -f t028-e16-zap t028-e16-srv t028-e16-gate t028-e16-exec >/dev/null 2>&1
  docker network rm "$NZ" "$NS" "$NC" >/dev/null 2>&1; rm -rf "$D"
  echo "left: containers=$(docker ps -aq --filter "label=$L" | wc -l) networks=$(docker network ls -q --filter "name=nt-t028-e16" | wc -l)"
}
trap cleanup EXIT
check() {  # check <подпись> <ожидаемое> <фактическое>
  if [ "$2" = "$3" ]; then echo "PASS $1: $3"; else echo "FAIL $1: ожидалось [$2], получено [$3]"; FAILS=$((FAILS + 1)); fi
}
HARD=(--read-only --cap-drop ALL --security-opt no-new-privileges)
for spec in "$NZ 10.231.35.0/28" "$NS 10.231.36.0/28" "$NC 10.231.37.0/28"; do
  set -- $spec
  docker network create --internal --label "$L" --opt com.docker.network.enable_ipv6=false --subnet "$2" "$1" >/dev/null || exit 1
done

# --- участники ---
# --no-healthcheck: проверка здоровья образа стенда (/healthz изнутри контейнера) не входит в счёт запросов стенда
docker run -d --label "$L" --name t028-e16-srv --network "$NS" --ip "$SIP" "${HARD[@]}" --no-healthcheck \
  -v "$D/srv.py:/srv.py:ro" --entrypoint python3 nulltrace-stand-negative:v02dev -u /srv.py >/dev/null
for _ in $(seq 1 50); do docker logs t028-e16-srv 2>&1 | grep -q '^ready' && break; sleep 0.1; done
gate_run() {
  docker rm -f t028-e16-gate >/dev/null 2>&1
  docker create --label "$L" --name t028-e16-gate --network "$NZ" --ip "$GZ" "${HARD[@]}" --memory 128m --pids-limit 128 \
    -e GATE_TARGET="$SRV" -e GATE_PROXY_LISTEN="$GZ:3128" -e GATE_CTL_LISTEN="$GC:3129" \
    -v "$D/gate_key:/run/secrets/gate_key:ro" nulltrace-gate:v02dev >/dev/null
  docker network connect --ip "$GS" "$NS" t028-e16-gate
  docker network connect --ip "$GC" "$NC" t028-e16-gate
  docker start t028-e16-gate >/dev/null
  for _ in $(seq 1 50); do docker logs t028-e16-gate 2>/dev/null | grep -q '"ev": "ready"' && break; sleep 0.1; done
}
gate_run
docker run -d --label "$L" --name t028-e16-exec --network "$NC" --ip 10.231.37.7 "${HARD[@]}" \
  -e GATE_CTL="$GC:3129" -v "$D/gatectl.py:/w/gatectl.py:ro" -v "$D/gate_key:/run/secrets/gate_key:ro" \
  -v "$ROOT/web/gate/src:/src/gate/src:ro" -v "$ROOT/web/core/src:/src/core/src:ro" \
  --entrypoint sleep nulltrace-stand-negative:v02dev infinity >/dev/null
docker run -d --label "$L" --name t028-e16-zap --network "$NZ" --ip 10.231.35.6 "${HARD[@]}" \
  --memory 2g --pids-limit 256 -e ZAP_HEAP=1024m --tmpfs /home/zap:size=256m,uid=1000,gid=1000 --tmpfs /tmp:size=64m \
  -v "$D/zap_key:/run/secrets/zap_api_key:ro" nulltrace-zap:v02dev >/dev/null
for _ in $(seq 1 90); do docker exec t028-e16-zap curl -s -o /dev/null -f http://127.0.0.1:8090/ && break; sleep 2; done
api() { docker exec t028-e16-zap sh -c "curl -s -H \"X-ZAP-API-Key: \$(cat /run/secrets/zap_api_key)\" 'http://127.0.0.1:8090/JSON/$1'"; }
api "network/action/setHttpProxy/?host=$GZ&port=3128" >/dev/null
api 'network/action/setHttpProxyEnabled/?enabled=true' >/dev/null
ctl() { docker exec t028-e16-exec python3 -I /w/gatectl.py "$@"; }
srvn() { docker logs t028-e16-srv 2>&1 | grep -c " $1\$"; }
zapreq() {  # zapreq <токен> <метод> <путь> [-m срок] → код ответа ZAP исполнителю
  local h=""; [ "$2" = HEAD ] && h="-I"
  docker exec t028-e16-zap curl -s -o /dev/null $h -m "${4:-12}" -w '%{http_code}' -x http://127.0.0.1:8090 \
    -H "X-NT-Permit: $1" "http://$SRV$3"
}
field() { python3 -c "import json,sys; print(json.loads(sys.stdin.read())['$1'])"; }
STAND_MAC=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NS\").MacAddress}}" t028-e16-srv)

zapx() {  # zapx <токен> <метод> <путь> [доп. curl-аргументы…] → «код ZAP/код выхода curl»
  local tok="$1" m="$2" p="$3"; shift 3; local h=""; [ "$m" = HEAD ] && h="-I"
  docker exec t028-e16-zap curl -s -o /dev/null $h -m 12 -w '%{http_code}' -x http://127.0.0.1:8090 \
    -H "X-NT-Permit: $tok" "$@" "http://$SRV$p"; echo "/$?"
}
closed() {  # why неоднозначной разметки (upstream-fin | downstream-closed) не сравнивается
  ctl chain "$1" "$2" | grep -E '^ev=upstream-(response|closed|connect-failed)' \
    | tr '\n' ';' \
    | sed -E 's/(ambiguous:[a-z-]+;ev=upstream-closed) why=(upstream-fin|downstream-closed)/\1/'
}

echo "## 1. Запуск"
check "boot: журнал = /v1/state" "$(docker logs t028-e16-gate 2>/dev/null | head -1 | field boot)" "$(ctl state | field boot)"
check "quiesced до прогона" "True" "$(ctl state | field quiesced)"
check "run/begin" "200 1 None" "$(ctl begin e16 "$SRV")"

echo "## 2. GATE-S01: лишние байты и ошибка разметки после начала передачи — не complete, не О1"
step=0
s01() {  # s01 <путь> <метод> <ожидаемая цепочка gate> <подпись>
  local tok pid rep res; read -r tok pid rep <<<"$(ctl permit e16 "$step" "$2" "$1")"; step=$((step + 1))
  res=$(zapx "$tok" "$2" "$1")
  echo "  $4: ZAP исполнителю (код/выход curl) = $res"
  check "$4: учёт gate" "$3" "$(closed e16 "$pid")"
  check "$4: стенд — запросов" "1" "$(srvn "$1")"
}
FE="ev=upstream-closed why=framing-error complete=False;"
s01 /a/cl0extra GET "ev=upstream-response status=200 framing=length:0;$FE" "Content-Length: 0 + лишние байты (тот же recv)"
s01 /a/headextra HEAD "ev=upstream-response status=200 framing=none;$FE" "HEAD + тело"
s01 /a/204extra GET "ev=upstream-response status=204 framing=none;$FE" "204 + байт"
s01 /a/304extra GET "ev=upstream-response status=304 framing=none;$FE" "304 + байт"
s01 /a/chextra GET "ev=upstream-response status=200 framing=chunked;$FE" "chunked с завершающим блоком + байт"
s01 /a/clsplit GET "ev=upstream-response status=200 framing=length:5;$FE" "Content-Length, лишние байты вторым сегментом"
s01 /a/chbadmid GET "ev=upstream-response status=200 framing=chunked;$FE" "chunked: неверный размер блока после начала передачи"
s01 /a/chcrlfmid GET "ev=upstream-response status=200 framing=chunked;$FE" "chunked: блок без CRLF после начала передачи"
# неоднозначная разметка: gate не завершает обмен сам; закрывает тот, кто раньше — стенд (FIN) или ZAP
s01 /a/amb1xx GET "ev=upstream-response status=200 framing=ambiguous:content-length-multiple;ev=upstream-closed complete=False;" "100 Continue, затем два Content-Length"

echo "## 3. GATE-S03: неоднозначный токен — без допуска; затем тот же токен верно — допуск"
read -r tok pid _ <<<"$(ctl permit e16 "$step" GET /b/tok)"; step=$((step + 1))
U0=$(ctl state | field unbound_denies)
echo "  токен дважды: ZAP = $(zapx "$tok" GET /b/tok -H "X-NT-Permit: $tok")"
echo "  токен заглавными: ZAP = $(zapx "$(echo "$tok" | tr a-f A-F)" GET /b/tok)"
echo "  токен и лишний символ: ZAP = $(zapx "${tok}0" GET /b/tok)"
check "стенд — запросов после трёх неоднозначных" "0" "$(srvn /b/tok)"
check "unbound_denies +3" "3" "$(( $(ctl state | field unbound_denies) - U0 ))"
check "затем тот же токен верно" "200/0" "$(zapx "$tok" GET /b/tok)"
check "стенд: запрос, полей X-NT-Permit в нём" "1 tok-fields 0" "$(srvn /b/tok) $(docker logs t028-e16-srv 2>&1 | grep '^tok-fields' | tail -1)"
# Иной Host через ZAP: исполнитель задаёт Host заголовком; фиксируется, что дошло до gate и стенда.
read -r tok pid _ <<<"$(ctl permit e16 "$step" GET /b/host)"; step=$((step + 1))
echo "  curl -H 'Host: other.example' через ZAP: ZAP = $(zapx "$tok" GET /b/host -H "Host: other.example")"
echo "  стенд получил: $(docker logs t028-e16-srv 2>&1 | grep '^host ' | tail -1)"
check "Host, полученный стендом, = цель (ZAP заменяет Host по URL)" "host ['$SRV']" "$(docker logs t028-e16-srv 2>&1 | grep '^host ' | tail -1)"
check "учёт gate: допуск по совпавшему запросу" "ev=upstream-response status=200 framing=length:2;ev=upstream-closed why=complete complete=True;" "$(closed e16 "$pid")"
# Однозначный токен при недопустимом запросе — через ZAP: метод HEAD по разрешению GET.
read -r tok pid _ <<<"$(ctl permit e16 "$step" GET /b/ok)"; step=$((step + 1))
check "однозначный токен, HEAD по разрешению GET — отказ" "403/0" "$(zapx "$tok" HEAD /b/ok)"
check "затем тот же токен верно — разрешение израсходовано" "403/0 0" "$(zapx "$tok" GET /b/ok) $(srvn /b/ok)"

echo "## 4. GATE-S02: run/end во время ACTIVE; quiesced; потеря ответа run/end"
read -r tok pid _ <<<"$(ctl permit e16 "$step" GET /c/drip)"; step=$((step + 1))
( zapx "$tok" GET /c/drip > "$D/drip" ) &
for _ in $(seq 1 50); do [ "$(srvn /c/drip)" = 1 ] && break; sleep 0.1; done
check "run/end во время обмена" "200 CLOSING 1" "$(ctl end e16)"
check "повтор run/end новым op_id (как после потери ответа)" "200 CLOSING 1" "$(ctl end e16)"
check "quiesced во время обмена" "False" "$(ctl state | field quiesced)"
wait
echo "  ZAP исполнителю (медленное тело, D_gate = 6 с) = $(cat "$D/drip")"
check "учёт gate" "ev=upstream-response status=200 framing=length:100;ev=upstream-closed why=deadline complete=False;" "$(closed e16 "$pid")"
for _ in $(seq 1 30); do [ "$(ctl state | field quiesced)" = True ] && break; sleep 0.1; done
ST=$(ctl state)
check "после обмена: run_state active upstream downstream handlers quiesced" "CLOSED 0 0 0 0 True" \
  "$(for f in run_state active upstream_sockets downstream_sockets proxy_handlers quiesced; do printf '%s ' "$(echo "$ST" | field $f)"; done | sed 's/ $//')"
V=$(ctl verify e16); echo "  $V"
check "целостность учёта" "problems=[] outcome=COMPLETED" "$(echo "$V" | grep -o 'problems=.*')"
check "стенд — всего запросов = допусков" "$(echo "$V" | grep -o 'admits=[0-9]*' | cut -d= -f2)" "$(docker logs t028-e16-srv 2>&1 | grep -c '^conn ')"

echo "## 4a. DRAINING: ZAP непрерывно обращается после CLOSED во время проверки quiesced"
ST=$(ctl state); SEQ0=$(echo "$ST" | field drain_rejects); N0=$(docker logs t028-e16-srv 2>&1 | grep -c '^conn ')
check "до бури: proxy_mode proxy_listening quiesced" "DRAINING 0 True" "$(for f in proxy_mode proxy_listening quiesced; do printf '%s ' "$(echo "$ST" | field $f)"; done | sed 's/ $//')"
( for i in $(seq 1 40); do zapx "$(printf '%032d' 0)" GET /d/ok; done > "$D/storm" ) &
( for i in $(seq 1 40); do zapx "$(printf '%032d' 0)" GET /d/ok; done > "$D/storm2" ) &
Q=""; for i in $(seq 1 30); do Q="$Q$(ctl state | python3 -c 'import json,sys; s=json.load(sys.stdin); print(s["quiesced"], s["proxy_handlers"], s["proxy_mode"])')|"; done
wait
check "различных снимков во время бури (30)" "1" "$(echo "$Q" | tr "|" "\n" | grep -v "^$" | sort -u | wc -l)"
check "снимок во время бури" "True 0 DRAINING" "$(echo "$Q" | tr '|' '\n' | grep -v '^$' | sort -u)"
echo "  ответы ZAP на 80 запросов бури (код/выход curl): $(cat "$D/storm" "$D/storm2" | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
check "сброшено принятых в DRAINING (обработчиков не создано)" "$SEQ0" "$(ctl state | field drain_rejects)"
check "стенд — новых запросов" "0" "$(( $(docker logs t028-e16-srv 2>&1 | grep -c '^conn ') - N0 ))"

echo "## 5. GATE-S02: остановка gate (SIGKILL) посреди ACTIVE"
check "run/begin e16k" "200 1 None" "$(ctl begin e16k "$SRV")"
OLD=$(ctl state | field boot)
A0=$(docker logs t028-e16-srv 2>&1 | grep -c '^aborted')
read -r tok pid _ <<<"$(ctl permit e16k 0 GET /k/drip)"
( zapx "$tok" GET /k/drip > "$D/kill" ) &
for _ in $(seq 1 50); do [ "$(srvn /k/drip)" = 1 ] && break; sleep 0.1; done
docker kill t028-e16-gate >/dev/null; wait
echo "  ZAP исполнителю после остановки gate = $(cat "$D/kill")"
sleep 1.5
check "стенд: передача тела прервана (сокет gate закрыт ядром)" "1" "$(( $(docker logs t028-e16-srv 2>&1 | grep -c '^aborted') - A0 ))"
docker start t028-e16-gate >/dev/null
for _ in $(seq 1 50); do [ -n "$(ctl state 2>/dev/null | field boot 2>/dev/null)" ] && break; sleep 0.1; done
check "boot сменился" "changed" "$([ "$OLD" != "$(ctl state | field boot)" ] && echo changed || echo same)"
check "учёт прервавшегося прогона" "404 run-unknown" "$(ctl ledger-code e16k)"
ST=$(ctl state)
check "после перезапуска: run_id proxy_mode quiesced (неактивна новая загрузка, не прежний прогон)" "None DRAINING True" \
  "$(for f in run_id proxy_mode quiesced; do printf '%s ' "$(echo "$ST" | field $f)"; done | sed 's/ $//')"
check "run/begin e16r" "200 1 None" "$(ctl begin e16r "$SRV")"
check "прежний токен — отказ, стенд без нового запроса" "403/0 1" "$(zapx "$tok" GET /k/drip) $(srvn /k/drip)"

echo "## 6. Журнал gate"
LOGS=$(docker logs t028-e16-gate 2>&1)
check "токен/ключ в журнале" "0" "$(printf '%s' "$LOGS" | grep -c -e "$tok" -e "$(cat "$D/gate_key")")"
check "строк журнала, кроме ready" "0" "$(printf '%s\n' "$LOGS" | grep '"ev"' | grep -vc '"ev": "ready"')"

echo "## Итог: FAIL = $FAILS"
