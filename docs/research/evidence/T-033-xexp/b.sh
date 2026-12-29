# T-033, эксперимент B: запрет исходящих в сетевом пространстве контейнера правилами с хоста (nsenter), без NET_ADMIN.
set -u; P=nt-t033b; IMG=python:3.12-slim
trap 'kill ${CAN:-0} 2>/dev/null; docker rm -f $P-egress $P-ok $P-other >/dev/null 2>&1; docker network rm $P >/dev/null 2>&1' EXIT
docker network create --ipv6 --subnet 10.239.34.0/28 --subnet fd00:33::/64 $P >/dev/null
SRV='import http.server,socket,threading
class S(http.server.ThreadingHTTPServer): address_family=socket.AF_INET6
for p in (443,8443):
    threading.Thread(target=S(("::",p),http.server.SimpleHTTPRequestHandler).serve_forever).start()'
RUN="docker run -d --network $P --cap-drop ALL --security-opt no-new-privileges --memory 64m --sysctl net.ipv4.ip_unprivileged_port_start=0"
$RUN --name $P-ok --ip 10.239.34.4 --ip6 fd00:33::4 $IMG python -c "$SRV" >/dev/null
$RUN --name $P-other --ip 10.239.34.5 --ip6 fd00:33::5 $IMG python -c "$SRV" >/dev/null
$RUN --name $P-egress --ip 10.239.34.3 --ip6 fd00:33::3 $IMG sleep 300 >/dev/null
python3 -m http.server 39333 --bind 0.0.0.0 -d /var/empty >/dev/null 2>&1 & CAN=$!
sleep 2
probe(){ docker exec $P-egress python -c '
import socket
for n,f,a in (("разрешённый 443",2,("10.239.34.4",443)),("тот же адрес, 8443",2,("10.239.34.4",8443)),("другой адрес 443",2,("10.239.34.5",443)),("хост через мост",2,("10.239.34.1",39333)),("IPv6 разрешённого узла",10,("fd00:33::4",443)),("IPv6 другого узла",10,("fd00:33::5",443))):
    s=socket.socket(f,1); s.settimeout(1.5)
    try: s.connect(a); r="ДОСТУПЕН"
    except Exception as e: r=type(e).__name__
    print("   ",n,":",r)
try: print("    DNS :",socket.gethostbyname("nt-t033b-other"))
except Exception as e: print("    DNS :",type(e).__name__)'; }
pid(){ docker inspect -f '{{.State.Pid}}' $P-egress; }
echo "1. До правил (положительный контроль)"; probe
nsenter -t $(pid) -n nft -f - <<'N'
table inet nt_egress {
 chain out { type filter hook output priority 0; policy drop;
  ip daddr 10.239.34.4 tcp dport 443 counter accept
  counter drop
 }
 chain in { type filter hook input priority 0; policy drop;
  ip saddr 10.239.34.4 tcp sport 443 ct state established counter accept
  counter drop
 }
}
N
echo "2. Правила применены: код $?"; probe
echo "   счётчики:"; nsenter -t $(pid) -n nft list table inet nt_egress | grep counter
echo "   правила на хосте: $(nft list tables | grep -c nt_egress)"
echo "3. Привилегии процесса egress: $(docker exec $P-egress grep CapEff /proc/1/status | tr '\t' ' ')"
docker exec $P-egress python -c 'import socket
try:
    s=socket.socket(16,3,12); s.bind((0,0)); import struct
    # NFT_MSG_DELTABLE в пакете nfnetlink: ожидается EPERM
    def m(t,fl,seq,body): return struct.pack("=IHHII",16+len(body),t,fl,seq,0)+body
    n=b"nt_egress\0"; a=struct.pack("=HH",4+len(n),1)+n; a+=b"\0"*(-len(a)%4)
    s.send(m(16,1,1,struct.pack("=BBH",0,0,socket.htons(10)))+m((10<<8)|2,5,2,struct.pack("=BBH",1,0,0)+a)+m(17,1,3,struct.pack("=BBH",0,0,socket.htons(10))))
    d=s.recv(4096); print("   удаление правил изнутри: errno",-struct.unpack("=i",d[16:20])[0])
except OSError as e: print("   удаление правил изнутри:",e.errno,e.strerror)'
docker restart -t 0 $P-egress >/dev/null; echo "4. После перезапуска контейнера: таблица есть? $(nsenter -t $(pid) -n nft list tables | grep -c nt_egress)"; probe
