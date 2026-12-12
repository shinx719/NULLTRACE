#!/usr/bin/env bash
# T-028 E24: обрыв тела шлюзом по сроку D_gate = 6 с (ZAP 2.17.1, network 0.33.0, прототип gate.py со строгой
# разметкой ответа). Только изолированный эксперимент; основная топология области не меняется.
# Сети Docker (обе internal): A = {ZAP, шлюз}, B = {шлюз, сервер retry.py}. Исполнитель эмулируется curl внутри
# контейнера ZAP со сроком 5 с (срок шага D_step). T_z = 4 с.
# Для каждого случая (своя пустая сессия ZAP):
#   exec   — код и код выхода curl (28 — срок клиента истёк);
#   rec    — появилась ли запись ZAP и когда (мс от отправки; опрос 0,25 с до 20 с), строка статуса, rtt, длина тела;
#   gate   — учёт шлюза по разрешению: upstream-connect, upstream-response (код, разметка), upstream-closed
#            (причина, мс, байт от стенда / передано ZAP, complete);
#   srv    — число запросов сервера (независимый счёт) и событие тела сервера (done / aborted);
#   after  — active и сокеты шлюза к серверу (/proc/net/tcp) после закрытия; стабильность числа записей (+2 с);
#   clean  — newSession, 0 сообщений в двух чтениях с интервалом 1 с, затем через 8 с снова 0 (поздней записи нет).
# Запуск на хосте Docker: bash docs/research/evidence/T-028-zexp/exp12.sh > out12.txt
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
  -e GATE_DEADLINE_S=6 -v "$D/gate.py:/gate.py:ro" --entrypoint python3 nulltrace-stand-negative:v02dev -u /gate.py >/dev/null
docker network connect "$NB" t028-exp-gate
docker start t028-exp-gate >/dev/null
GATE_A="$(ip_of t028-exp-gate "$NA")"
docker run -d --label "$L" --name t028-exp-zap --network "$NA" "${HARD[@]}" \
  --memory 2g --pids-limit 256 -e ZAP_HEAP=1024m --tmpfs /home/zap:size=256m,uid=1000,gid=1000 --tmpfs /tmp:size=64m \
  -v "$D/key:/run/secrets/zap_api_key:ro" nulltrace-zap:v02dev >/dev/null
for i in $(seq 1 90); do docker exec t028-exp-zap curl -s -o /dev/null -f http://127.0.0.1:8090/ && break; sleep 2; done
api() { docker exec t028-exp-zap sh -c "curl -s -H \"X-ZAP-API-Key: \$(cat /run/secrets/zap_api_key)\" 'http://127.0.0.1:8090/JSON/$1'"; }
nmsg() { api core/view/numberOfMessages/ | grep -o '[0-9][0-9]*' | head -1; }
ctl() { docker exec t028-exp-gate python3 /gate.py ctl "$@"; }
tok() { head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
tid() { printf '%s' "$1" | sha256sum | cut -c1-8; }
srvn() { docker logs t028-exp-srv 2>&1 | grep -c " /exp/$1\$"; }
srvev() { docker logs t028-exp-srv 2>&1 | grep -c "^body-$1:$2\$"; }
gl() { docker logs t028-exp-gate 2>/dev/null; }
ms_since() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
# Сводка записи ZAP: строка статуса, rtt, длина тела (разбор JSON на хосте; тела синтетические)
recsum() {
  api "core/view/messages/?baseurl=http://$SRV/exp/$1" | python3 -c '
import json, sys
m = json.load(sys.stdin).get("messages", [])
print("count=%d" % len(m) + "".join(" [%s rtt=%s body=%d]" % (x["responseHeader"].split("\r\n")[0], x["rtt"], len(x["responseBody"])) for x in m))'
}
gsum() {  # учёт шлюза по хешу токена
  local id=$1
  local up; up=$(gl | grep "\"permit\": \"$id\"" | grep -c '"ev": "upstream-connect"')
  local rs; rs=$(gl | grep "\"permit\": \"$id\"" | grep '"ev": "upstream-response"' | grep -o '"status": [0-9]*, "framing": "[^"]*"' | tr -d '"')
  local cl; cl=$(gl | grep "\"permit\": \"$id\"" | grep '"ev": "upstream-closed"' | python3 -c '
import json, sys
for ln in sys.stdin:
    e = json.loads(ln)
    print("why=%s ms=%s up=%s down=%s complete=%s framing=%s err=%s" % (e["why"], e["ms"], e["bytes_up"], e["bytes"], e["complete"], e["framing"], e["framing_error"]))')
  echo "connect=$up response=[${rs}] closed=[${cl}]"
}
# c24 <подпись> <режим> <метод> <срок клиента, с>
c24() {
  local label=$1 m=$2 meth=$3 lim=$4
  api core/action/newSession/ >/dev/null
  local n0; n0=$(nmsg)
  local t; t=$(tok); local id; id=$(tid "$t")
  local b; b=$(srvn "$m"); local bd; bd=$(srvev done "$m"); local ba; ba=$(srvev aborted "$m")
  ctl permit "$t" "$meth" "http://$SRV/exp/$m" 502 >/dev/null
  local h=""; [ "$meth" = HEAD ] && h="-I"
  local t0; t0=$(date +%s%N)
  local out; out=$(docker exec t028-exp-zap curl -s -o /dev/null $h -m "$lim" -w '%{http_code}' -x http://127.0.0.1:8090 \
    -H "X-NT-Permit: $t" "http://$SRV/exp/$m"; echo " exit=$?")
  local tc; tc=$(ms_since "$t0")
  local trec="none" i
  for i in $(seq 1 80); do
    [ "$(nmsg)" -ge 1 ] 2>/dev/null && { trec="$(ms_since "$t0")ms"; break; }
    sleep 0.25
  done
  for i in $(seq 1 40); do [ "$(ctl active | grep -o '[0-9][0-9]*')" = 0 ] && break; sleep 0.25; done
  local tg; tg=$(ms_since "$t0")
  local n1; n1=$(nmsg); sleep 2; local n2; n2=$(nmsg)
  echo "### $label: $meth /exp/$m, клиент -m $lim"
  echo "  exec:  code=$out client_ms=$tc"
  echo "  rec:   first_record=$trec $(recsum "$m") stable=$n1->$n2 (session_start=$n0)"
  echo "  gate:  $(gsum "$id") gate_idle_at_ms=$tg"
  echo "  srv:   requests=$(( $(srvn "$m") - b )) body_done=$(( $(srvev done "$m") - bd )) body_aborted=$(( $(srvev aborted "$m") - ba ))"
  echo "  after: $(ctl active) conns=$(ctl conns)"
  api core/action/newSession/ >/dev/null
  local c1; c1=$(nmsg); sleep 1; local c2; c2=$(nmsg); sleep 8; local c3; c3=$(nmsg)
  echo "  clean: newSession -> $c1,$c2 (+1 с), через 8 с: $c3"
}

echo "## 0. версия; адреса (синтетические, внутренние сети эксперимента); D_gate = 6 с, T_z = 4 с"
api core/view/version/; echo
echo "srv=$SRV gate_a=$GATE_A zap_networks=$(docker inspect -f '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' t028-exp-zap)"
api 'core/action/setOptionTimeoutInSecs/?Integer=4' >/dev/null; api core/view/optionTimeoutInSecs/; echo
api "network/action/setHttpProxy/?host=$GATE_A&port=3128" >/dev/null
api 'network/action/setHttpProxyEnabled/?enabled=true' >/dev/null
api network/view/getHttpProxy/; echo; api network/view/isHttpProxyEnabled/; echo; api network/view/getHttpProxyExclusions/; echo
gl | grep '"ev": "ready"'

echo "## 1. контроль: полный ответ"
c24 ok-length ok GET 5
c24 ok-chunked chok GET 5
c24 drip-5s-length drip GET 8
c24 head-complete-hold headhold HEAD 5
echo "## 2. обрыв тела шлюзом по D_gate (медленное тело 12 с)"
c24 cut-length cldrip GET 5
c24 cut-chunked chdrip GET 5
c24 cut-close closedrip GET 5
c24 cut-length-client-stop cldrip GET 1
echo "## 3. обрыв тела стендом до срока (RST / FIN)"
c24 length-rst partial GET 5
c24 length-fin clfin GET 5
c24 chunked-rst chrst GET 5
c24 chunked-fin chfin GET 5
c24 close-rst closerst GET 5
c24 close-fin closefin GET 5
echo "## 4. без ответа"
c24 no-response-rst reset GET 5
c24 no-response-fin close GET 5
c24 head-hang hang HEAD 5

echo "## 5. журнал ZAP: повторы (класс исключения)"
docker logs t028-exp-zap 2>&1 | grep -o 'ZapHttpRequestRetryExec - Recoverable I/O exception ([a-zA-Z0-9_.]*)' | sort | uniq -c
echo "## 6. итог учёта шлюза"
gl | grep -o '"ev": "[a-z-]*"' | sort | uniq -c
gl | grep '"ev": "upstream-closed"' | grep -o '"why": "[a-z-]*"' | sort | uniq -c
echo "final: $(ctl active) conns=$(ctl conns)"
