# own uniquely named networks/containers only; removed by id
P=nt037-$(openssl rand -hex 3); IMG=python:3.12-slim; M=()
snap(){ iptables-save | sed 's/\[[0-9]*:[0-9]*\]//;/^#/d' > /tmp/$P-$1-4; ip6tables-save | sed 's/\[[0-9]*:[0-9]*\]//;/^#/d' > /tmp/$P-$1-6; nft list ruleset 2>/dev/null | sed 's/packets [0-9]* bytes [0-9]*//' > /tmp/$P-$1-n; ip route > /tmp/$P-$1-r; ls /sys/class/net > /tmp/$P-$1-i; }
trap 'docker rm -f "${M[@]}" >/dev/null 2>&1; docker network rm $P-out $P-site >/dev/null 2>&1; snap after; for x in 4 6 n r i; do cmp -s /tmp/$P-before-$x /tmp/$P-after-$x && echo "host $x: same" || { echo "host $x: DIFF"; diff /tmp/$P-before-$x /tmp/$P-after-$x | head -5; }; done; rm -f /tmp/$P-*' EXIT
snap before
docker network create --subnet 10.239.37.0/28 $P-out >/dev/null || exit 1
docker network create --subnet 203.0.113.0/28 -o com.docker.network.bridge.gateway_mode_ipv4=routed $P-site >/dev/null || exit 1
c=$(docker run -d --cap-drop ALL --security-opt no-new-privileges --sysctl net.ipv4.ip_unprivileged_port_start=0 --network $P-site --ip 203.0.113.4 -p 443 $IMG python -I -c "
import socket
l=socket.create_server(('0.0.0.0',443))
while 1:
  c,a=l.accept(); print(a[0],flush=True); c.sendall(b'ok'); c.close()"); M+=($c)
sleep 1.5; snap during
docker run --rm --cap-drop ALL --network $P-out --ip 10.239.37.5 $IMG python -I -c "
import socket
for p in (443,8443):
  s=socket.socket(); s.settimeout(2)
  try: s.connect(('203.0.113.4',p)); print(p, s.recv(9))
  except OSError as e: print(p, e)"
echo "site saw: $(docker logs $c)"
diff /tmp/$P-before-4 /tmp/$P-during-4 | grep '^[<>]'
