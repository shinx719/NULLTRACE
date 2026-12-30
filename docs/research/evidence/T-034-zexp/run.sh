# T-034: два независимых ZAP (прежний и исправленный клиент) в internal-сети. Имена уникальны, удаляется только созданное здесь.
# Аргумент — каталог с old/lab_runner (main 74ba2fc), new/lab_runner (исправление) и pages.py. Вывод — out.txt.
set -u; H=$1; W=$(mktemp -d); IDS=""; NET=""; P=nt-t034-$(openssl rand -hex 4)
trap 'for c in $IDS; do docker rm -f "$c" >/dev/null 2>&1; done; [ -n "$NET" ] && docker network rm "$NET" >/dev/null 2>&1; rm -rf "$W"' EXIT
K=$(openssl rand -hex 24); printf %s "$K" > "$W/key"; chmod 755 "$W"; chmod 644 "$W/key"
NET=$(docker network create --internal "$P") || exit 1
for v in old new; do
 z=$(docker run -d --name $P-zap-$v --network $P --read-only --tmpfs /home/zap:size=256m,uid=1000,gid=1000,mode=0700 --tmpfs /tmp:size=64m,mode=1777 --memory 1500m --cpus 1.5 --cap-drop ALL --security-opt no-new-privileges -e ZAP_HEAP=768m -e ZAP_PORT=8090 -v "$W/key:/run/secrets/zap_api_key:ro" nulltrace-zap:v02dev) || exit 1; IDS="$IDS $z"
 c=$(docker create --name $P-c-$v --network $P --read-only --memory 256m --cap-drop ALL --security-opt no-new-privileges -e PYTHONDONTWRITEBYTECODE=1 -v "$H/$v:/src:ro" -v "$H/pages.py:/x.py:ro" python:3.12-slim python /x.py /src $v $P-zap-$v "$K" $P-c-$v) || exit 1; IDS="$IDS $c"
 docker start -a "$c" > "$W/$v.log" 2>&1 &
done
wait; cat "$W/old.log" "$W/new.log"
