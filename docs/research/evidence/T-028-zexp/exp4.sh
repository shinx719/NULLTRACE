#!/usr/bin/env bash
# Изолированные эксперименты T-028 (checkpoint review #1): свойства ZAP на синтетическом сервере.
# Сеть internal + isolated, метка org.nulltrace.test=t028-exp; всё удаляется в конце. v0.1.0 не затрагивается.
set -uo pipefail
D="$(cd "$(dirname "$0")" && pwd)"
L=org.nulltrace.test=t028-exp
NET=nt-t028-exp
W="$(mktemp -d)"; chmod 755 "$W"
head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40 >"$W/k"; chmod 644 "$W/k"
cleanup() {
  docker rm -f $(docker ps -aq --filter "label=$L") >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  rm -rf "$W"
}
trap cleanup EXIT
cleanup >/dev/null 2>&1; W="$(mktemp -d)"; chmod 755 "$W"
head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40 >"$W/k"; chmod 644 "$W/k"
docker network create --internal --label "$L" -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$NET" >/dev/null
docker run -d --name t028-zap --label "$L" --network "$NET" --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true --memory 2g --pids-limit 256 -e ZAP_HEAP=1024m \
  --tmpfs /home/zap:size=256m,uid=1000,gid=1000,mode=0700 --tmpfs /tmp:size=64m,mode=1777 \
  -v "$W/k:/run/secrets/zap_api_key:ro" nulltrace-zap:v02dev >/dev/null
docker run -d --name t028-srv --network-alias srv --label "$L" --network "$NET" --read-only --cap-drop ALL \
  --entrypoint python3 -v "$D/big.py:/opt/big.py:ro" nulltrace-area-probe:v02dev /opt/big.py >/dev/null
ZIP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" t028-zap)"
SIP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" t028-srv)"
c() { docker run --rm -e M="${M:-GET}" --label "$L" --network "$NET" --read-only --cap-drop ALL --entrypoint python3 \
  -v "$D/client.py:/opt/c.py:ro" -v "$W/k:/run/k:ro" nulltrace-area-probe:v02dev /opt/c.py "$ZIP" "$@"; }
slog() { docker logs t028-srv 2>&1 | tail -n "${1:-5}"; }
echo "zap=$ZIP srv=$SIP"
for i in $(seq 1 60); do c api core/view/version >/dev/null 2>&1 && break; sleep 3; done
c api core/view/version

echo "## E10. Сохранение тайм-аута после newSession"
c api core/action/setOptionTimeoutInSecs Integer=5
c api core/action/newSession
c api core/view/optionTimeoutInSecs
echo "## E10b. Капающее тело: байт каждые 3 с, 6 байт (18 с), клиент закрывает через 1 с"
c proxy "http://$SIP:8080/drip/3/6" - 65536 1
for t in 4 8 12 16 20; do sleep 4; echo "t~+$t: $(c api core/view/numberOfMessages)"; done
slog 3; c msgs
echo "## E10c. Пауза в теле больше тайм-аута: байт каждые 7 с, 3 байта"
c api core/action/newSession >/dev/null
c proxy "http://$SIP:8080/drip/7/3" - 65536 1
for t in 4 8 12 16 24; do sleep 4; echo "t~+$t: $(c api core/view/numberOfMessages)"; done
sleep 4; slog 4; c msgs
echo "## E11. Поздняя запись: slow/4, обрыв клиентом 1 с, сразу newSession"
c api core/action/newSession >/dev/null
c proxy "http://$SIP:8080/slow/4" - 65536 1
c api core/action/newSession
sleep 6; slog 2
c api core/view/numberOfMessages
c msgs
echo DONE
