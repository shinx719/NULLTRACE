#!/usr/bin/env bash
# T-028 Q21-A: работоспособность upstream-прокси ZAP 2.17.1 (network 0.33.0) и прототипа шлюза однократного
# обращения gate.py. Только изолированный эксперимент; основная топология области не меняется.
# Сети Docker (обе internal, без выхода наружу): A = {ZAP, шлюз}, B = {шлюз, сервер retry.py}. ZAP не имеет
# маршрута к серверу — обход шлюза физически невозможен (проверяется). Случайный ключ API и токены разрешений
# создаются на прогон и удаляются; всё удаляется в конце (trap).
# Запуск на хосте Docker: bash docs/research/evidence/T-028-zexp/exp11.sh > out11.txt
# Для каждого случая: код прокси ZAP, число запросов, принятых сервером (независимый счёт), и учёт шлюза по
# разрешению (upstream = исходящих соединений к серверу, deny = локальных отказов).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
L=org.nulltrace.test=t028-exp
NA=nt-t028-exp-a
NB=nt-t028-exp-b
D="$(mktemp -d)"; chmod 755 "$D"
head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 40 > "$D/key"; chmod 644 "$D/key"
cp "$HERE/retry.py" "$D/srv.py"; cp "$HERE/gate.py" "$D/gate.py"; chmod 644 "$D/srv.py" "$D/gate.py"
cleanup() {
  docker rm -f t028-exp-zap t028-exp-srv t028-exp-gate >/dev/null 2>&1
  docker network rm "$NA" "$NB" >/dev/null 2>&1; rm -rf "$D"
  echo "left: containers=$(docker ps -aq --filter "label=$L" | wc -l) networks=$(docker network ls -q --filter "name=nt-t028-exp" | wc -l)"
}
trap cleanup EXIT
HARD=(--read-only --cap-drop ALL --security-opt no-new-privileges)
docker network create --internal --label "$L" "$NA" >/dev/null
docker network create --internal --label "$L" "$NB" >/dev/null
docker run -d --label "$L" --name t028-exp-srv --network "$NB" "${HARD[@]}" \
  -v "$D/srv.py:/srv.py:ro" --entrypoint python3 nulltrace-stand-negative:v02dev -u /srv.py >/dev/null
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1"; }
SRV="$(ip_of t028-exp-srv "$NB"):8080"
docker create --label "$L" --name t028-exp-gate --network "$NA" "${HARD[@]}" -e GATE_STAND="$SRV" \
  -v "$D/gate.py:/gate.py:ro" --entrypoint python3 nulltrace-stand-negative:v02dev -u /gate.py >/dev/null
docker network connect "$NB" t028-exp-gate
docker start t028-exp-gate >/dev/null
GATE_A="$(ip_of t028-exp-gate "$NA")"
docker run -d --label "$L" --name t028-exp-zap --network "$NA" "${HARD[@]}" \
  --memory 2g --pids-limit 256 -e ZAP_HEAP=1024m --tmpfs /home/zap:size=256m,uid=1000,gid=1000 --tmpfs /tmp:size=64m \
  -v "$D/key:/run/secrets/zap_api_key:ro" nulltrace-zap:v02dev >/dev/null
for i in $(seq 1 90); do docker exec t028-exp-zap curl -s -o /dev/null -f http://127.0.0.1:8090/ && break; sleep 2; done
api() { docker exec t028-exp-zap sh -c "curl -s -H \"X-ZAP-API-Key: \$(cat /run/secrets/zap_api_key)\" 'http://127.0.0.1:8090/JSON/$1'"; echo; }
ctl() { docker exec t028-exp-gate python3 /gate.py ctl "$@"; }
tok() { head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
tid() { printf '%s' "$1" | sha256sum | cut -c1-8; }
srvn() { docker logs t028-exp-srv 2>&1 | grep -c " /exp/$1\$"; }
gl() { docker logs t028-exp-gate 2>/dev/null; }
# req <токен> <метод> <путь> [таймаут клиента] → код прокси ZAP
req() {
  local h=""; [ "$2" = HEAD ] && h="-I"
  docker exec t028-exp-zap curl -s -o /dev/null $h -m "${4:-30}" -w '%{http_code}' -x http://127.0.0.1:8090 \
    -H "X-NT-Permit: $1" "http://$SRV/exp/$3"
}
# case <подпись> <путь> <метод> <on_abort> [таймаут клиента] — одно разрешение, один запрос исполнителя
case1() {
  local t; t=$(tok); local b; b=$(srvn "$2")
  ctl permit "$t" "$3" "http://$SRV/exp/$2" "$4" >/dev/null
  local t0; t0=$(date +%s%N)
  local code; code=$(req "$t" "$3" "$2" "${5:-30}")
  local t1; t1=$(date +%s%N); sleep "${6:-1}"
  local id; id=$(tid "$t")
  local up; up=$(gl | grep "\"permit\": \"$id\"" | grep -c '"ev": "upstream-connect"')
  local dn; dn=$(gl | grep "\"permit\": \"$id\"" | grep -c '"ev": "deny"')
  local cl; cl=$(gl | grep "\"permit\": \"$id\"" | grep '"ev": "upstream-closed"' | grep -o '"why": "[^"]*", "bytes": [0-9]*, "ms": [0-9]*' | tr -d '"' | tr '\n' ';')
  printf '%-22s proxy=%s server=%s gate_upstream=%s gate_deny=%s elapsed_ms=%s closed=[%s]\n' "$1" "$code" \
    "$(( $(srvn "$2") - b ))" "$up" "$dn" "$(( (t1 - t0) / 1000000 ))" "$cl"
}

echo "## 0. версия; адреса (синтетические, внутренние сети эксперимента)"
api core/view/version/
echo "srv=$SRV gate_a=$GATE_A zap_networks=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' t028-exp-zap)"
api 'core/action/setOptionTimeoutInSecs/?Integer=4' >/dev/null; api core/view/optionTimeoutInSecs/

echo "## 1. обход: прямое соединение ZAP → сервер (без upstream-прокси)"
b=$(srvn bypass)
echo "direct_curl_from_zap_container=$(docker exec t028-exp-zap curl -s -o /dev/null -m 5 -w '%{http_code}' "http://$SRV/exp/bypass"; echo " exit=$?")"
echo "via_zap_proxy_disabled=$(req x GET bypass 15) server=$(( $(srvn bypass) - b ))"

echo "## 2. включение upstream-прокси"
api "network/action/setHttpProxy/?host=$GATE_A&port=3128"
api 'network/action/setHttpProxyEnabled/?enabled=true'
api network/view/getHttpProxy/; api network/view/isHttpProxyEnabled/; api network/view/getHttpProxyExclusions/

echo "## 3. режимы сервера, шлюз отвечает 502 на обрыв до первого байта (T_z = 4 с)"
for m in ok hdr redirect reset close partial late hang drip; do case1 "$m" "$m" GET 502; done
echo "## 3a. строка запроса и заголовки, полученные сервером (только имена)"
docker logs t028-exp-srv 2>&1 | grep '^hdr '
echo "## 3b. записи ZAP: строка запроса, Host, строка статуса (hdr, reset, redirect)"
for m in hdr reset redirect; do
  j=$(api "core/view/messages/?baseurl=http://$SRV/exp/$m")
  echo "$m: $(echo "$j" | grep -o '"requestHeader":"[^\\]*' | head -1) | $(echo "$j" | grep -o 'Host: [^\\]*' | head -1) | $(echo "$j" | grep -o '"responseHeader":"[^\\]*' | head -1) | permit_header_in_zap_record=$(echo "$j" | grep -c 'X-NT-Permit')"
done

echo "## 4. зеркальный обрыв (шлюз передаёт RST в ZAP): повторы ZAP должны получить отказ без исходящего обращения"
for m in reset close late; do case1 "mirror-$m" "$m" GET mirror; done

echo "## 5. разрешения: нет, повтор, несовпадение метода и пути, конкуренция"
b=$(srvn noperm); echo "no-permit proxy=$(req nopermit GET noperm) server=$(( $(srvn noperm) - b ))"
t=$(tok); b=$(srvn reuse); ctl permit "$t" GET "http://$SRV/exp/reuse" >/dev/null
echo "reuse first=$(req "$t" GET reuse) second=$(req "$t" GET reuse) server=$(( $(srvn reuse) - b ))"
t=$(tok); b=$(srvn mism); ctl permit "$t" GET "http://$SRV/exp/mism" >/dev/null
echo "method-mismatch HEAD=$(req "$t" HEAD mism) then_GET=$(req "$t" GET mism) server=$(( $(srvn mism) - b ))"
t=$(tok); b=$(srvn other); ctl permit "$t" GET "http://$SRV/exp/mism2" >/dev/null
echo "path-mismatch other=$(req "$t" GET other) server_other=$(( $(srvn other) - b ))"
t=$(tok); b=$(srvn conc); ctl permit "$t" GET "http://$SRV/exp/conc" >/dev/null
codes=$(docker exec t028-exp-zap sh -c "for i in 1 2 3 4 5 6 7 8; do curl -s -o /dev/null -w '%{http_code} ' -x http://127.0.0.1:8090 -H 'X-NT-Permit: $t' http://$SRV/exp/conc & done; wait")
sleep 1; echo "concurrent8 codes=[$codes] server=$(( $(srvn conc) - b )) gate_upstream=$(gl | grep "\"permit\": \"$(tid "$t")\"" | grep -c upstream-connect)"

echo "## 6. остановка клиента: hang, клиент прерывает через 1 с"
case1 "client-stop-hang" hang GET 502 1 10
case1 "client-stop-drip" drip GET 502 1 8
echo "drip_aborted_by_server_side=$(docker logs t028-exp-srv 2>&1 | grep -c '^drip-aborted')"

echo "## 7. keep-alive: соединений ZAP → шлюз на запрос (upstream-connect с разными conn)"
echo "upstream_connects=$(gl | grep -c '"ev": "upstream-connect"') distinct_conn=$(gl | grep '"ev": "upstream-connect"' | grep -o '"conn": [0-9]*' | sort -u | wc -l)"
echo "## 8. остаток соединений шлюз → сервер: учёт шлюза и /proc/net/tcp"
ctl active; echo "conns=$(ctl conns)"

echo "## 9. перезапуск шлюза: разрешение, выданное до перезапуска, не действует"
t=$(tok); ctl permit "$t" GET "http://$SRV/exp/restart" >/dev/null
docker restart -t 1 t028-exp-gate >/dev/null; sleep 2
b=$(srvn restart); echo "after_restart proxy=$(req "$t" GET restart) server=$(( $(srvn restart) - b ))"
echo "## 10. шлюз остановлен: ZAP не может обойти его"
docker stop -t 1 t028-exp-gate >/dev/null
b=$(srvn down); echo "gate_down proxy=$(req "$t" GET down 30) server=$(( $(srvn down) - b ))"

echo "## 11. журнал ZAP: повторы (класс исключения) — для сравнения с учётом шлюза"
docker logs t028-exp-zap 2>&1 | grep -o 'ZapHttpRequestRetryExec - Recoverable I/O exception ([a-zA-Z0-9_.]*)' | sort | uniq -c
echo "## 12. итог учёта шлюза по событиям (все прогоны до перезапуска и после)"
docker logs t028-exp-gate 2>/dev/null | grep -o '"ev": "[a-z-]*"' | sort | uniq -c
docker logs t028-exp-gate 2>/dev/null | grep '"ev": "deny"' | grep -o '"why": "[a-z-]*"' | sort | uniq -c
