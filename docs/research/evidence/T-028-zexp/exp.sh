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

echo "## E0. Опции сети/тайм-аутов, доступные через API"
for p in network/view/getConnectionTimeoutInSecs core/view/optionTimeoutInSecs network/view/getHttpProxy \
  pscan/view/maxAlertsPerRule core/view/optionMaximumResponseSize; do c api "$p"; done

echo "## E1. Привязка к IP: URL с IP стенда и Host=имя"
c api core/action/newSession
c proxy "http://$SIP:8080/a" "stand-x:8080"
slog 1
c msgs

echo "## E2. Имя хоста в URL (разрешает сам ZAP)"
c proxy "http://srv:8080/b"
slog 1

echo "## E3. Обрыв клиентом во время ответа стенда (slow 6 с, клиент закрывает через 1 с)"
c api core/action/newSession
c proxy "http://$SIP:8080/slow/6" - 65536 1
sleep 8; slog 3
c api core/view/numberOfMessages
c msgs

echo "## E4. Редирект: ZAP-прокси не следует 302"
c api core/action/newSession
c proxy "http://$SIP:8080/redir"
slog 2; c msgs

echo "## E5. Большие ответы: 1 МиБ, 32 МиБ (клиент читает 64 КиБ), 300 МиБ"
for n in 1048576 33554432 314572800; do
  c api core/action/newSession >/dev/null
  c proxy "http://$SIP:8080/size/$n" - 65536
  sleep 3; slog 1
  c api core/view/numberOfMessages
  c api core/view/messages start=0 count=1 | cut -c1-80
  docker exec t028-zap sh -c 'du -sk /home/zap /tmp 2>/dev/null' | tr '\n' ' '; echo
  docker exec t028-zap sh -c 'cat /sys/fs/cgroup/memory.peak 2>/dev/null || cat /sys/fs/cgroup/memory/memory.max_usage_in_bytes'
  docker inspect -f '{{.State.Status}} oom={{.State.OOMKilled}}' t028-zap
done

echo "## E6. Маркер в tmpfs: до и после newSession"
c api core/action/newSession >/dev/null
c proxy "http://$SIP:8080/marker" >/dev/null
sleep 2
echo "files-with-marker before: $(docker exec t028-zap sh -c 'grep -rl NTEXPMARKER7f3a9c /home/zap /tmp 2>/dev/null | wc -l')"
c api pscan/action/clearQueue >/dev/null; c api core/action/newSession >/dev/null; sleep 1
echo "files-with-marker after: $(docker exec t028-zap sh -c 'grep -rl NTEXPMARKER7f3a9c /home/zap /tmp 2>/dev/null | wc -l')"
c api core/view/numberOfMessages
echo DONE
