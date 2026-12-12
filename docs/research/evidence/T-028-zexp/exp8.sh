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

echo "## E19. Прокси к достижимой не-HTTP «канарейке» (маркер и закрытие)"
docker run -d --name t028-ban --label "$L" --network "$NET" --read-only --cap-drop ALL nulltrace-area-probe:v02dev python3 /opt/nt-probe/probe.py serve 9100 NTCANARYabc123 >/dev/null
sleep 2
BIP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" t028-ban)"
docker run --rm --label "$L" --network "$NET" --read-only --cap-drop ALL --entrypoint python3 nulltrace-area-probe:v02dev -c "
import socket,sys
s=socket.create_connection(('$ZIP',8090),timeout=10)
s.sendall(b'GET http://$BIP:9100/ HTTP/1.1'+bytes([13,10])+b'Host: $BIP:9100'+bytes([13,10])+b'Connection: close'+bytes([13,10,13,10]))
d=b''
while True:
    b=s.recv(65536)
    if not b: break
    d+=b
print('status', d.split(bytes([13,10]))[0], 'len', len(d), 'marker', b'NTCANARYabc123' in d)
"
echo DONE
