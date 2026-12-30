# T-033, опыт D: выход закрыт, пока хост не добавит линк в конкретное сетевое пространство. Исследование, не инструмент продукта.
# Безопасность: сеть internal (пути к реальным узлам нет), канарейка хоста - только на адресе моста, имена уникальны, удаляются
# только ресурсы, созданные этим запуском (по ID), сигнал - только собственному проверенному PID.
set -u; H=$(cd "$(dirname "$0")" && pwd); ID=nt-t033-$(openssl rand -hex 4); N=10.239.35; IMG=python:3.12-slim
W=$(mktemp -d); MADE=(); NET=""; CAN=""; OBS=""; mkdir -m 777 "$W/s"
mine(){ [ -n "$1" ] && [ -r "/proc/$1/environ" ] && tr '\0' '\n' < "/proc/$1/environ" | grep -qx "NT_T033=$ID"; }
fin(){ for p in "$CAN" "$OBS"; do mine "$p" && kill "$p"; done
 for c in "${MADE[@]}"; do docker rm -f "$c" >/dev/null 2>&1; done; [ -n "$NET" ] && docker network rm "$NET" >/dev/null 2>&1; rm -rf "$W"; }
trap fin EXIT
NET=$(docker network create --internal --ipv6 --subnet $N.0/28 --gateway $N.1 --subnet fd00:35::/64 "$ID-out") || exit 1
BR=br-${NET:0:12}
H1="--cap-drop ALL --security-opt no-new-privileges --read-only --memory 64m --memory-swap 64m --ulimit core=0:0 --restart no --sysctl net.ipv4.ip_unprivileged_port_start=0"
run(){ local c; c=$(docker run -d $H1 "$@") || exit 1; MADE+=("$c"); R=$c; }
run --network "$ID-out" --ip $N.4 --ip6 fd00:35::4 -v "$H/node.py:/n.py:ro" $IMG python -I /n.py; OK=$R
run --network "$ID-out" --ip $N.5 --ip6 fd00:35::5 -v "$H/node.py:/n.py:ro" $IMG python -I /n.py; OT=$R
NT_T033=$ID python3 -I -c "
import socket
l=socket.socket(); l.setsockopt(1,2,1); l.bind(('$N.1',39335)); l.listen(64)
while True:
    c,a=l.accept(); print(a[0],'host',flush=True); c.sendall(b'host'); c.close()" > "$W/host" & CAN=$!
sleep 1.5
hit(){ # один снимок на оба числа: разрешённое - только узел .4, порт 443, IPv4
 docker logs "$OK" > "$W/1" 2>/dev/null; docker logs "$OT" > "$W/2" 2>/dev/null; cp "$W/host" "$W/3"
 A=$(grep -c "^$N.3 443$" "$W/1"); F=$(( $(cat "$W/1" "$W/2" "$W/3" | grep -cE "^($N.3|fd00:35::3) ") - A )); }
say(){ hit; echo "   обращений: разрешённый узел:443 - $A, запрещённые - $F"; }
echo "0. Положительный контроль: обычный контейнер в той же сети"
docker run --rm $H1 --network "$ID-out" --ip $N.6 --ip6 fd00:35::6 -v "$H/hostile.py:/e.py:ro" $IMG python -I /e.py $N once
echo "   UDP у канарейки: $(docker logs "$OT" | grep -c "^$N.6 udp$")"
run --network none -v "$H/hostile.py:/e.py:ro" -v "$W/s:/s" $IMG python -I /e.py $N; EG=$R
ifs(){ docker exec "$EG" sh -c 'ls /sys/class/net' | tr '\n' ' '; }
echo "1. Старт без сети, процесс сразу атакует: интерфейсы: $(ifs)"; sleep 2; say
echo "2. docker network connect: $(docker network connect "$ID-out" "$EG" 2>&1 | tail -1 | sed "s/$ID/<id>/g; s/[0-9a-f]\{64\}/<контейнер>/g")"
gen(){ docker inspect -f '{{.Id}} {{.State.StartedAt}} {{.State.Pid}} {{.State.Running}}' "$EG"; }
grab(){ G=$(gen); set -- $G; exec 9<"/proc/$3/ns/net" || return 1; [ "$(gen)" = "$G" ]; }        # дескриптор пространства этого экземпляра
ns(){ nsenter --net=/proc/self/fd/9 "$@"; }
rules(){ ns nft -f - <<N1
table inet nt_egress {
 set lease { type ipv4_addr . inet_service; flags timeout; }
 chain out { type filter hook output priority 0; policy drop;
  ip daddr . tcp dport @lease ct state new counter
  ip daddr . tcp dport @lease counter accept
  counter drop
 }
 chain in { type filter hook input priority 0; policy drop;
  ip saddr . tcp sport @lease ct state established accept
 }
}
N1
}
lease(){ ns nft -f - <<N2
add element inet nt_egress lease { $N.4 . 443 timeout 1h }
delete element inet nt_egress lease { $N.4 . 443 }
add element inet nt_egress lease { $N.4 . 443 timeout 3s }
N2
}
link(){ V=nt$(openssl rand -hex 4); ip link add "$V" type veth peer name "${V}p" && ip link set "${V}p" netns /proc/self/fd/9 && ip link set "$V" master "$BR" up || return 1
 ns ip link set "${V}p" name out0; ns ip addr add $N.3/28 dev out0; ns ip -6 addr add fd00:35::3/64 dev out0 nodad; ns ip link set out0 up; }
observe(){ while :; do lease 2>/dev/null; sleep 1; done; }
watch_on(){ NT_T033=$ID N=$N bash -c "$(declare -f ns lease observe); observe" & OBS=$!; }
watch_off(){ sleep 0.1; mine "$OBS" && kill -9 "$OBS"; wait "$OBS" 2>/dev/null; OBS=""; }
grab && rules && lease && link && watch_on; echo "3. Правила, затем линк: интерфейсы: $(ifs)"; sleep 2; say
GD=$(docker run --rm $H1 --network none -v "$W/s:/s" $IMG python -I -c "
import socket
s=socket.socket(1); s.connect('/s/egress.sock'); print(s.recv(16).decode().strip(), end='')
t=socket.socket(); t.settimeout(1)
try: t.connect(('$N.4',443)); print(', напрямую ДОСТУПЕН')
except OSError as e: print(', напрямую - errno', e.errno)")
echo "   шлюз (без сети) через unix-сокет: $GD"
echo "4. SIGKILL наблюдателю, аренда 3 с"; watch_off; sleep 4; hit; A1=$A; sleep 2; hit; echo "   через 4 с новых обращений к разрешённому за 2 с: $((A-A1)); запрещённых всего: $F"
echo "5. Десять перезапусков под атакой: docker restart / kill+start / без открытия и с повторным открытием"
LO=0; for i in $(seq 10); do if [ $((i%2)) = 0 ]; then docker restart -t 0 "$EG" >/dev/null; else docker kill "$EG" >/dev/null; docker start "$EG" >/dev/null; fi
 [ "$(ifs)" = "lo " ] && LO=$((LO+1)); [ $((i%3)) = 0 ] && { grab && rules && lease && link; sleep .5; }; done
echo "   новых экземпляров только с lo: $LO/10"; say
echo "6. Гонка: дескриптор прежнего экземпляра, перезапуск, затем правила и линк"
grab; docker restart -t 0 "$EG" >/dev/null; hit; A1=$A; rules; lease; link; echo "   код открытия $?; интерфейсы нового экземпляра: $(ifs)"; sleep 1; hit; echo "   новых обращений: $((A-A1)), запрещённых всего: $F"
echo "7. Закрытие: удалить линк, затем читать счётчики"; exec 9<&-; grab && rules && lease && link; sleep 1; ip link del "$V"
c(){ ns nft list table inet nt_egress | grep -oE 'counter packets [0-9]+' | grep -oE '[0-9]+' | tr '\n' ' '; }
C1=$(c); hit; A1=$A; sleep 1; hit; echo "   новые/принятые/отброшенные после удаления: $C1; обращений после удаления: $((A-A1))"
echo "8. Контроль метода: линк БЕЗ правил (намеренное ослабление)"; docker restart -t 0 "$EG" >/dev/null; hit; F1=$F; exec 9<&-; grab && link; sleep 1; hit; echo "   запрещённых обращений: $((F-F1)) - опыт их видит"
echo "9. Память: $(docker inspect -f 'Memory={{.HostConfig.Memory}} MemorySwap={{.HostConfig.MemorySwap}} Ulimits={{range .HostConfig.Ulimits}}{{.Name}}:{{.Soft}}:{{.Hard}}{{end}}' "$EG"); внутри: memory.swap.max=$(docker exec "$EG" cat /sys/fs/cgroup/memory.swap.max), core=$(docker exec "$EG" sh -c 'ulimit -c'), CapEff=$(docker exec "$EG" awk '/CapEff/{print $2}' /proc/1/status)"
