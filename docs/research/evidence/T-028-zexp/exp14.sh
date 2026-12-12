#!/usr/bin/env bash
# T-028 E26 (GATE-03): источник лишних сообщений ZAP после newSession (E25: numberOfMessages = 3–4 при одном
# допуске шлюза). Разделяются: HTTP-запросы, принятые шлюзом (весь учёт шлюза, включая отказы без разрешения),
# записи истории ZAP (id, тип истории, строка запроса, код) и узлы дерева сайта (sites, urls).
# Только изолированный эксперимент (основная топология области не меняется). Сети Docker internal с фиксированными
# подсетями эксперимента: A = {ZAP, шлюз} 10.231.27.0/28, B = {шлюз, сервер} 10.231.28.0/28. Сервер всегда
# 10.231.28.10:8080. Шлюз: D_gate = 6 с, B_gate = 50 МиБ, TTL_permit = 2 с. Исполнитель эмулируется curl в ZAP.
# Запуск на хосте Docker: bash docs/research/evidence/T-028-zexp/exp14.sh > out14.txt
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


# snap <метка>: счётчики и полный перечень записей ZAP, дерево сайта, учёт шлюза с прошлого снимка
GL0=0
snap() {
  echo "### $1"
  echo "numberOfMessages=$(nmsg) numberOfMessages(baseurl=http://$SRV/)=$(api "core/view/numberOfMessages/?baseurl=http://$SRV/" | grep -o '[0-9][0-9]*' | head -1) numberOfMessages(baseurl=http://$SRV/exp/)=$(api "core/view/numberOfMessages/?baseurl=http://$SRV/exp/" | grep -o '[0-9][0-9]*' | head -1)"
  api core/view/messages/ | python3 -c '
import json, sys
d = json.load(sys.stdin)["messages"]
print(f"history_records={len(d)}")
for m in d:
    req = m.get("requestHeader", "").split("\r\n")
    host = next((x[5:].strip() for x in req[1:] if x.lower().startswith("host:")), "")
    st = m.get("responseHeader", "").split("\r\n")[0]
    kv = " ".join(k + "=" + str(m.get(k)) for k in ("id", "type", "rtt", "tags"))
    print("  " + kv + " req=[" + req[0][:90] + "] host=" + host + " resp=[" + st[:40] + "]")'
  echo "sites=$(api core/view/sites/)"
  echo "urls=$(api core/view/urls/)"
  echo "hosts=$(api core/view/hosts/)"
  local n; n=$(gl | wc -l)
  echo "gate_events_since_last ($((n - GL0))):"
  gl | tail -n +"$((GL0 + 1))" | python3 -c '
import json, sys
for ln in sys.stdin:
    e = json.loads(ln)
    k = {k: e[k] for k in ("ev", "why", "line", "host", "names", "permit", "cls") if k in e}
    print("  " + json.dumps(k, ensure_ascii=False))'
  GL0=$n
}

echo "## 0. версия; конфигурация ZAP (обновления, проверки при старте)"
api core/view/version/; echo
for o in "autoupdate/view/optionCheckOnStart/" "autoupdate/view/optionCheckAddonUpdates/" "autoupdate/view/optionDownloadNewRelease/" \
         "core/view/optionUseProxyChain/" "network/view/getHttpProxyExclusions/" "pscan/view/recordsToScan/"; do
  echo "$o -> $(api "$o")"
done
GL0=$(gl | wc -l)
snap "A. до настройки upstream-прокси (ZAP только запущен)"
setup_zap
sleep 10
snap "B. upstream-прокси включён, 10 с простоя, запросов нет"
api core/action/newSession/ >/dev/null
sleep 3
snap "C. сразу после newSession (3 с)"
echo "request: $(one GET ok)"
sleep 5
snap "D. после одного запроса с разрешением (5 с)"
sleep 30
snap "E. ещё 30 с простоя"
api core/action/newSession/ >/dev/null
echo "request (1 МиБ): $(one GET size/1048576 30)"
sleep 5
snap "F. newSession + запрос 1 МиБ (как E25 §5)"
api core/action/newSession/ >/dev/null
docker exec t028-exp-zap curl -s -o /dev/null -m 5 -x http://127.0.0.1:8090 "http://$SRV/exp/ok"
sleep 3
snap "G. newSession + запрос без разрешения (шлюз 403)"
api core/action/newSession/ >/dev/null
for k in 1 2 3; do one GET ok >/dev/null; done
sleep 3
snap "H. newSession + три запроса с разрешением к одному URL"
echo "## журнал ZAP: исходящие обращения ZAP"
docker logs t028-exp-zap 2>&1 | grep -iE 'check.?for.?update|callhome|telemetry|zaproxy\.org|github|ZapGetMethod|Unable to|UnknownHost' | cut -c1-200 | sort | uniq -c | head -20
echo "final: $(ctl active) conns=$(ctl conns)"
