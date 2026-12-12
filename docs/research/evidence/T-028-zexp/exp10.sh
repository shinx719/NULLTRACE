#!/usr/bin/env bash
# T-028 Q21 (checkpoint review #10): повторы запроса ZAP 2.17.1 (nulltrace-zap:v02dev, network 0.33.0) при обрыве
# соединения сервером до ответа. Внутренняя сеть Docker без выхода наружу, случайный ключ API, синтетический сервер
# retry.py (образ стенда nulltrace-stand-negative:v02dev, только python3); всё удаляется в конце.
# Запуск на хосте Docker: bash docs/research/evidence/T-028-zexp/exp10.sh > out10.txt
# Для каждого режима — код ответа прокси ZAP и число запросов, принятых сервером (физических обращений).
# Прогон 1 — тайм-аут ZAP по умолчанию (20 с), прогон 2 — T_z = 4 с, как задаёт исполнитель (§4.1 п. 3).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
L=org.nulltrace.test=t028-exp
NET=nt-t028-exp
D="$(mktemp -d)"; chmod 755 "$D"
head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 40 > "$D/key"; chmod 644 "$D/key"
cp "$HERE/retry.py" "$D/srv.py"; chmod 644 "$D/srv.py"
cleanup() {
  docker rm -f t028-exp-zap t028-exp-srv >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; rm -rf "$D"
  echo "left: containers=$(docker ps -aq --filter "label=$L" | wc -l) networks=$(docker network ls -q --filter "name=$NET" | wc -l)"
}
trap cleanup EXIT
docker network create --internal --label "$L" "$NET" >/dev/null
docker run -d --label "$L" --name t028-exp-srv --network "$NET" --read-only --cap-drop ALL \
  --security-opt no-new-privileges -v "$D/srv.py:/srv.py:ro" --entrypoint python3 nulltrace-stand-negative:v02dev -u /srv.py >/dev/null
docker run -d --label "$L" --name t028-exp-zap --network "$NET" --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 2g --pids-limit 256 -e ZAP_HEAP=1024m --tmpfs /home/zap:size=256m,uid=1000,gid=1000 --tmpfs /tmp:size=64m \
  -v "$D/key:/run/secrets/zap_api_key:ro" nulltrace-zap:v02dev >/dev/null
for i in $(seq 1 90); do docker exec t028-exp-zap curl -s -o /dev/null -f http://127.0.0.1:8090/ && break; sleep 2; done
api() { docker exec t028-exp-zap sh -c "curl -s -H \"X-ZAP-API-Key: \$(cat /run/secrets/zap_api_key)\" 'http://127.0.0.1:8090/JSON/$1'"; echo; }
echo "## версия, дополнения"
api core/view/version/
api autoupdate/view/installedAddons/ | grep -o '"id":"[a-z]*","[^}]*"version":"[0-9.]*"' | sed 's/"id":"\([a-z]*\)".*"version":"\([0-9.]*\)"/\1 \2/' | sort | tr '\n' ' '; echo
echo "## API core и network: элементы со словом retr (view, action) — пусто, если настройки нет"
docker exec t028-exp-zap sh -c 'k=$(cat /run/secrets/zap_api_key); for c in core network; do for t in view action; do
  curl -s -H "X-ZAP-API-Key: $k" "http://127.0.0.1:8090/UI/$c/$t/" | grep -o -i "[a-zA-Z]*retr[a-zA-Z]*" | sort -u | sed "s/^/$c\/$t: /"; done; done; echo "(конец)"'
run() {  # подпись
  echo "## $1"
  for m in ok reset close partial late hang; do
    before=$(docker logs t028-exp-srv 2>&1 | grep -c " /exp/$m\$")
    t0=$(date +%s%N)
    code=$(docker exec t028-exp-zap curl -s -o /dev/null -m 60 -w '%{http_code}' -x http://127.0.0.1:8090 "http://t028-exp-srv:8080/exp/$m")
    t1=$(date +%s%N); sleep 1
    after=$(docker logs t028-exp-srv 2>&1 | grep -c " /exp/$m\$")
    printf '%-8s proxy=%s server_requests=%s elapsed_ms=%s\n' "$m" "$code" "$((after - before))" "$(( (t1 - t0) / 1000000 ))"
  done
}
api core/view/optionTimeoutInSecs/
run "тайм-аут ZAP по умолчанию"
api 'core/action/setOptionTimeoutInSecs/?Integer=4'
api core/view/optionTimeoutInSecs/
run "T_z = 4 с"
echo "## журнал ZAP: повторы (класс исключения)"
docker logs t028-exp-zap 2>&1 | grep -o 'ZapHttpRequestRetryExec - Recoverable I/O exception ([a-zA-Z0-9_.]*)' | sort | uniq -c
