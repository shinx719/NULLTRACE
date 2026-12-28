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
c() { docker run --rm --label "$L" --network "$NET" --read-only --cap-drop ALL --entrypoint python3 \
  -v "$D/client.py:/opt/c.py:ro" -v "$W/k:/run/k:ro" nulltrace-area-probe:v02dev /opt/c.py "$ZIP" "$@"; }
slog() { docker logs t028-srv 2>&1 | tail -n "${1:-5}"; }
echo "zap=$ZIP srv=$SIP"
for i in $(seq 1 60); do c api core/view/version >/dev/null 2>&1 && break; sleep 3; done
c api core/view/version

echo "## E7. Тайм-аут ZAP к стенду: setOptionTimeoutInSecs=5, slow/10, клиент закрывает через 1 с"
c api core/action/setOptionTimeoutInSecs Integer=5
c api core/view/optionTimeoutInSecs
c api core/action/newSession >/dev/null
c proxy "http://$SIP:8080/slow/10" - 65536 1
sleep 12; slog 3
c msgs
echo "## E7b. тот же тайм-аут, клиент ждёт ответа прокси"
c api core/action/newSession >/dev/null
c proxy "http://$SIP:8080/slow/10" - 65536 15
sleep 1; slog 2
c msgs
echo "## E8. Порог записи больших сообщений"
for n in 4194304 8388608 10485760 12582912 16777216 25165824; do
  c api core/action/newSession >/dev/null
  c proxy "http://$SIP:8080/size/$n" - 65536 >/dev/null
  sleep 2
  echo "size=$n $(c api core/view/numberOfMessages)"
done
echo "## E9. HEAD через прокси и порядок id"
c api core/action/newSession >/dev/null
docker run --rm --label "$L" --network "$NET" --read-only --cap-drop ALL --entrypoint python3 nulltrace-area-probe:v02dev -c "
import socket
for p in ['/h1','/h2/x','/h3']:
    s=socket.create_connection(('$ZIP',8090)); m='HEAD' if p=='/h2/x' else 'GET'
    s.sendall(f'{m} http://$SIP:8080{p} HTTP/1.1
Host: x
Connection: close

'.encode()); print(m,p,s.recv(200).split(b'
')[0]); s.close()
"
sleep 1; c msgs
echo DONE
