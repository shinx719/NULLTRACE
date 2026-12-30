# T-037: чтение состояния машины после прогона. Ничего не меняет. Имена стенда: nt037*, линки nx*.
echo "forwarding v6 all/default: $(cat /proc/sys/net/ipv6/conf/all/forwarding) $(cat /proc/sys/net/ipv6/conf/default/forwarding)"
for i in /proc/sys/net/ipv6/conf/eth0; do echo "eth0 forwarding $(cat $i/forwarding) accept_ra $(cat $i/accept_ra)"; done
echo "== ip6tables-save"; ip6tables-save | grep -v '^#'
echo "== v6 routes"; ip -6 route | head; ip -6 addr show scope global
echo "== leftovers"; docker ps -a --format '{{.Names}}' | grep nt037; docker network ls --format '{{.Name}}' | grep nt037; ls /sys/class/net | grep '^nx'; ls -d /run/nt037* 2>/dev/null; pgrep -af 'egress|node.py'
echo "== nets with v6"; docker network inspect $(docker network ls -q) --format '{{.Name}} {{.EnableIPv6}}'
echo "== daemon"; cat /etc/docker/daemon.json 2>/dev/null; docker ps --format '{{.Names}} {{.Status}}'; uptime -s
grep -rn "ipv6" /etc/sysctl.conf /etc/sysctl.d 2>/dev/null | head
