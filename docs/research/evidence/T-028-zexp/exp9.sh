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

echo "## E20. core/view/messages и core/view/alerts по одному: смысл start при count = 1 (T-028 §5)"
for u in /a /h2/x/y /b /redir; do c proxy "http://$SIP:8080$u"; done
sleep 3
docker run --rm --label "$L" --network "$NET" --read-only --cap-drop ALL --entrypoint python3 \
  -v "$W/k:/run/k:ro" nulltrace-area-probe:v02dev -c "
import json, urllib.parse, urllib.request
K = open('/run/k').read().strip()
def api(p, **q):
    u = 'http://$ZIP:8090/JSON/' + p + '/' + ('?' + urllib.parse.urlencode(q) if q else '')
    with urllib.request.urlopen(urllib.request.Request(u, headers={'X-ZAP-API-Key': K}), timeout=10) as r:
        return json.loads(r.read())
n = int(api('core/view/numberOfMessages')['numberOfMessages'])
print('numberOfMessages', n)
print('all', [(m['id'], m['type']) for m in api('core/view/messages')['messages']])
for k in range(n + 2):
    print('messages start', k, 'count 1', [(m['id'], m['type']) for m in api('core/view/messages', start=str(k), count='1')['messages']])
for k in (0, 1, 2):
    print('messages start', k, 'count 2', [(m['id'], m['type']) for m in api('core/view/messages', start=str(k), count='2')['messages']])
na = int(api('core/view/numberOfAlerts')['numberOfAlerts'])
print('numberOfAlerts', na)
print('alerts all', [(a['id'], a['messageId']) for a in api('core/view/alerts')['alerts']])
for k in range(min(na, 3) + 2):
    print('alerts start', k, 'count 1', [(a['id'], a['messageId']) for a in api('core/view/alerts', start=str(k), count='1')['alerts']])
print('currentTasks', api('pscan/view/currentTasks'))
print('recordsToScan', api('pscan/view/recordsToScan'))
"
echo "## E21. Тайм-аут ZAP к стенду T_z = 4 (§4.1 п. 3)"
c api core/action/setOptionTimeoutInSecs Integer=4
c api core/view/optionTimeoutInSecs
echo DONE
