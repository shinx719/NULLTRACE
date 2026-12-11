#!/usr/bin/env bash
# T-028 E25: идентичность конечной точки стенда (MAC, ARP, Docker Id, StartedAt) при пересоздании с тем же IP;
# закрытие HEAD-соединения сбросом; недоступный стенд; большие ответы через шлюз (B_gate) и запись ZAP; TTL_permit.
# Только изолированный эксперимент (основная топология области не меняется). Сети Docker internal с фиксированными
# подсетями эксперимента: A = {ZAP, шлюз} 10.231.27.0/28, B = {шлюз, сервер} 10.231.28.0/28. Сервер всегда
# 10.231.28.10:8080. Шлюз: D_gate = 6 с, B_gate = 50 МиБ, TTL_permit = 2 с. Исполнитель эмулируется curl в ZAP.
# Запуск на хосте Docker: bash docs/research/evidence/T-028-zexp/exp13.sh > out13.txt
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
L=org.nulltrace.test=t028-exp
NA=nt-t028-exp-a
NB=nt-t028-exp-b
SIP=10.231.28.10
SRV="$SIP:8080"
GA=10.231.27.5
GB=10.231.28.5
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
docker network create --internal --label "$L" --subnet 10.231.27.0/28 "$NA" >/dev/null || exit 1
docker network create --internal --label "$L" --subnet 10.231.28.0/28 "$NB" >/dev/null || exit 1
srv_run() {  # [доп. аргументы docker run] — сервер retry.py на фиксированном IP
  docker run -d --label "$L" --name t028-exp-srv --network "$NB" --ip "$SIP" "${HARD[@]}" "$@" \
    -v "$D/srv.py:/srv.py:ro" --entrypoint python3 nulltrace-stand-negative:v02dev -u /srv.py >/dev/null
  for _ in $(seq 1 50); do docker logs t028-exp-srv 2>&1 | grep -q '^ready' && break; sleep 0.1; done
}
gate_run() {  # [доп. -e] — шлюз на фиксированных IP в A и B
  docker rm -f t028-exp-gate >/dev/null 2>&1
  docker create --label "$L" --name t028-exp-gate --network "$NA" --ip "$GA" "${HARD[@]}" -e GATE_STAND="$SRV" \
    -e GATE_DEADLINE_S=6 -e GATE_MAX_BYTES=52428800 -e GATE_TTL_S=2 "$@" \
    -v "$D/gate.py:/gate.py:ro" --entrypoint python3 nulltrace-stand-negative:v02dev -u /gate.py >/dev/null
  docker network connect --ip "$GB" "$NB" t028-exp-gate
  docker start t028-exp-gate >/dev/null
  for _ in $(seq 1 50); do docker logs t028-exp-gate 2>/dev/null | grep -q '"ev": "ready"' && break; sleep 0.1; done
}
srv_run
gate_run
docker run -d --label "$L" --name t028-exp-zap --network "$NA" --ip 10.231.27.6 "${HARD[@]}" \
  --memory 2g --pids-limit 256 -e ZAP_HEAP=1024m --tmpfs /home/zap:size=256m,uid=1000,gid=1000 --tmpfs /tmp:size=64m \
  -v "$D/key:/run/secrets/zap_api_key:ro" nulltrace-zap:v02dev >/dev/null
for i in $(seq 1 90); do docker exec t028-exp-zap curl -s -o /dev/null -f http://127.0.0.1:8090/ && break; sleep 2; done
api() { docker exec t028-exp-zap sh -c "curl -s -H \"X-ZAP-API-Key: \$(cat /run/secrets/zap_api_key)\" 'http://127.0.0.1:8090/JSON/$1'"; }
nmsg() { api core/view/numberOfMessages/ | grep -o '[0-9][0-9]*' | head -1; }
ctl() { docker exec t028-exp-gate python3 /gate.py ctl "$@"; }
tok() { head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
tid() { printf '%s' "$1" | sha256sum | cut -c1-8; }
srvn() { docker logs t028-exp-srv 2>&1 | grep -c " /exp/$1\$"; }
gl() { docker logs t028-exp-gate 2>/dev/null; }
gev() { gl | grep "\"permit\": \"$1\"" | python3 -c '
import json, sys
out = []
for ln in sys.stdin:
    e = json.loads(ln)
    k = {k: e[k] for k in ("ev", "why", "cls", "peer_mac", "bytes", "bytes_up", "complete", "ms", "age_ms") if k in e}
    out.append(" ".join(f"{a}={b}" for a, b in k.items()))
print(" | ".join(out))'; }
ident() {  # Id (12), StartedAt, MAC и IP сервера в B; «отпечаток» — sha256 этих полей (как поля area_inspect)
  docker inspect t028-exp-srv --format "{{.Id}} {{.State.StartedAt}} {{(index .NetworkSettings.Networks \"$NB\").MacAddress}} {{(index .NetworkSettings.Networks \"$NB\").IPAddress}}" \
    | awk '{ printf "id=%s started=%s mac=%s ip=%s ", substr($1,1,12), $2, $3, $4; print $0 }' \
    | { read -r a b c d full; echo "$a $b $c $d fp=$(printf '%s' "$full" | sha256sum | cut -c1-12)"; }
}
garp() { docker exec t028-exp-gate cat /proc/net/arp | awk -v ip="$SIP" '$1 == ip { print "gate_arp=" $4 " flags=" $3 }'; }
# one <метод> <путь> [срок клиента] [пауза перед запросом] → строка: код, стенд, события шлюза
one() {
  local t; t=$(tok); local b; b=$(srvn "$2")
  ctl permit "$t" "$1" "http://$SRV/exp/$2" 502 >/dev/null
  sleep "${4:-0}"
  local h=""; [ "$1" = HEAD ] && h="-I"
  local t0; t0=$(date +%s%N)
  local code; code=$(docker exec t028-exp-zap curl -s -o /dev/null $h -m "${3:-5}" -w '%{http_code}' -x http://127.0.0.1:8090 \
    -H "X-NT-Permit: $t" "http://$SRV/exp/$2")
  local ms=$(( ($(date +%s%N) - t0) / 1000000 ))
  for _ in $(seq 1 40); do [ "$(ctl active | grep -o '[0-9][0-9]*')" = 0 ] && break; sleep 0.25; done
  echo "code=$code client_ms=$ms server=$(( $(srvn "$2") - b )) gate=[$(gev "$(tid "$t")")]"
}
setup_zap() {
  api 'core/action/setOptionTimeoutInSecs/?Integer=4' >/dev/null
  api "network/action/setHttpProxy/?host=$GA&port=3128" >/dev/null
  api 'network/action/setHttpProxyEnabled/?enabled=true' >/dev/null
}

echo "## 0. версия; фиксированные адреса эксперимента; D_gate = 6 с, B_gate = 50 МиБ, TTL_permit = 2 с"
api core/view/version/; echo
docker version --format 'docker server {{.Server.Version}}'
setup_zap; api network/view/getHttpProxy/; echo
gl | grep '"ev": "ready"'

echo "## 1. идентичность конечной точки: пересоздание сервера с тем же IP (5 раз)"
echo "srv#0: $(ident)"
echo "  request: $(one GET ok)"
echo "  $(garp)"
for n in 1 2 3 4 5; do
  docker rm -f t028-exp-srv >/dev/null; srv_run
  echo "srv#$n: $(ident)"
  echo "  before_request $(garp)"
  echo "  request: $(one GET ok)"
  echo "  after_request $(garp)"
done

echo "## 2. ложное совпадение MAC: новый контейнер с явно заданным MAC прежнего"
prev_mac=$(docker inspect t028-exp-srv --format "{{(index .NetworkSettings.Networks \"$NB\").MacAddress}}")
echo "srv#prev: $(ident)"
docker rm -f t028-exp-srv >/dev/null; srv_run --mac-address "$prev_mac"
echo "srv#same-mac: $(ident)"
echo "  request: $(one GET ok)"

echo "## 3. HEAD: конец сообщения по заголовкам, стенд держит соединение — шлюз закрывает сбросом"
echo "  request: $(one HEAD headhold)"
sleep 1; echo "  gate_sockets_to_stand: $(ctl conns)"

echo "## 4. стенд недоступен"
docker rm -f t028-exp-srv >/dev/null
docker run -d --label "$L" --name t028-exp-srv --network "$NB" --ip "$SIP" "${HARD[@]}" --entrypoint sleep \
  nulltrace-stand-negative:v02dev 600 >/dev/null
api core/action/newSession/ >/dev/null
echo "no-listener (IP есть, порт закрыт): $(one GET ok)"
echo "  zap_messages=$(nmsg) $(api "core/view/messages/?baseurl=http://$SRV/exp/ok" | grep -o '"responseHeader":"[^\\]*' | head -1)"
docker rm -f t028-exp-srv >/dev/null
api core/action/newSession/ >/dev/null
echo "no-host (адреса нет в сети): $(one GET ok 10)"
echo "  zap_messages=$(nmsg) $(api "core/view/messages/?baseurl=http://$SRV/exp/ok" | grep -o '"responseHeader":"[^\\]*' | head -1)"
srv_run

echo "## 5. большие ответы через шлюз (B_gate = 50 МиБ): запись ZAP и размер ответа API"
for size in 1048576 8388608 16777216 25165824 33554432 51380224 62914560; do
  api core/action/newSession/ >/dev/null
  r=$(one GET "size/$size" 60)
  rec=none
  for _ in $(seq 1 80); do [ "$(nmsg)" -ge 1 ] 2>/dev/null && { rec=yes; break; }; sleep 0.25; done
  sleep 2
  apib=$(api "core/view/messages/?baseurl=http://$SRV/exp/size/$size" | wc -c)
  st=$(api "core/view/messages/?baseurl=http://$SRV/exp/size/$size" | grep -o '"responseHeader":"[^\\]*' | head -1 | cut -c1-40)
  echo "size=$size $r"
  echo "  zap: record=$rec messages=$(nmsg) api_messages_bytes=$apib status=[$st]"
done
api core/action/newSession/ >/dev/null

echo "## 6. TTL_permit = 2 с: задержка разрешение → расходование через ZAP (30 запросов подряд)"
for _ in $(seq 1 30); do one GET ok >/dev/null; done
gl | grep '"ev": "admit"' | tail -n 30 | grep -o '"age_ms": [0-9]*' | awk '{ print $2 }' | sort -n \
  | awk '{ a[NR] = $1 } END { printf "admit_age_ms: n=%d min=%d p50=%d p95=%d max=%d\n", NR, a[1], a[int(NR*0.5)], a[int(NR*0.95)], a[NR] }'
echo "pause 1.5 s before request: $(one GET ok 5 1.5)"
echo "pause 2.5 s before request: $(one GET ok 5 2.5)"
echo "## 6a. искусственная задержка доставки запроса в шлюзе (GATE_RECV_DELAY_S), шлюз пересоздан"
for delay in 1.0 2.5; do
  gate_run -e "GATE_RECV_DELAY_S=$delay"; setup_zap
  echo "recv_delay=${delay}s: $(one GET ok 10)"
done

echo "## 7. журнал ZAP: повторы"
docker logs t028-exp-zap 2>&1 | grep -o 'ZapHttpRequestRetryExec - Recoverable I/O exception ([a-zA-Z0-9_.]*)' | sort | uniq -c
echo "final: $(ctl active) conns=$(ctl conns)"
