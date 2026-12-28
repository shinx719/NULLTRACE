#!/usr/bin/env bash
# Эксперимент T-030: ZAP 2.17.1 и стенд helpdesk в отдельной internal-сети; случайные учётные данные.
# Запуск: exp.sh drive1.py | exp.sh drive2.py (вывод — out1.txt, out2.txt).
set -u
D="$(cd "$(dirname "$0")" && pwd)"; N=nt-t030-exp; W=$(mktemp -d); chmod 755 $W
cleanup() { docker rm -f $N-zap $N-stand >/dev/null 2>&1; docker network rm $N >/dev/null 2>&1; rm -rf "$W"; }
trap cleanup EXIT
U="tester-$(openssl rand -hex 4)"; P="$(openssl rand -hex 16)"; K="$(openssl rand -hex 20)"
printf '{"username":"%s","password":"%s"}' "$U" "$P" > $W/cred; echo "$K" > $W/key; chmod 444 $W/*
docker network create --internal $N >/dev/null
docker run -d --name $N-stand --network $N --read-only --cap-drop ALL --tmpfs /tmp:mode=1777 -v $W/cred:/run/secrets/stand_credentials:ro -v "$D/${1:-drive1.py}":/drive.py:ro nulltrace-stand-helpdesk:v02dev >/dev/null
docker run -d --name $N-zap --network $N --read-only --cap-drop ALL --security-opt no-new-privileges -m 2g --cpus 2 -e ZAP_HEAP=1024m -e ZAP_PORT=8090 -v $W/key:/run/secrets/zap_api_key:ro --tmpfs /home/zap:size=256m,uid=1000,gid=1000,mode=0700 --tmpfs /tmp:size=64m,mode=1777 nulltrace-zap:v02dev >/dev/null
ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $1; }
for i in $(seq 1 45); do docker exec $N-zap curl -s -o /dev/null -f http://localhost:8090/ && break; sleep 2; done
drive() { printf '["%s","%s","%s"]\n' "$K" "$P" "$U" | docker exec -i $N-stand python3 /drive.py "$(ip $N-zap)" "$(ip $N-stand)" $1; }
scan() { # файлы tmpfs ZAP с маркерами: пароль, логин, cookie
  C=$(docker exec $N-stand cat /tmp/ck)
  for m in P U C; do echo "$1 $m files: $(printf '%s' "${!m}" | docker exec -i $N-zap sh -c 'read -r x; grep -rlaF -- "$x" /home/zap /tmp 2>/dev/null | tr "\n" " "') zap-log: $(docker logs $N-zap 2>&1 | grep -cF -- "${!m}") stand-log: $(docker logs $N-stand 2>&1 | grep -cF -- "${!m}")"; done; }
drive ""; scan "ДО newSession"
docker exec $N-zap curl -s -H "X-ZAP-API-Key: $K" http://localhost:8090/JSON/core/action/newSession/ ; echo
sleep 2; scan "ПОСЛЕ newSession"
echo "стенд:"; docker logs $N-stand 2>&1 | grep -v healthz
