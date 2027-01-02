# anonymous throwaway netns: nothing on the host is touched
unshare -n bash -c '
ip link set lo up
NOW=$(date +%s)
nft -f - <<X
table inet t {
 set ticket { type ipv4_addr . inet_service; flags timeout; elements = { 127.0.0.1 . 443 timeout 4s } }
 set lease { type ipv4_addr . inet_service; flags timeout; elements = { 127.0.0.1 . 443 timeout 1400ms } }
 chain alive {
  meta time < $((NOW+3)) counter accept
 }
 chain out { type filter hook output priority 0; policy drop;
  tcp flags & (syn|fin|rst) != 0 counter log group 7
  ip daddr . tcp dport @ticket ip daddr . tcp dport @lease jump alive
  counter drop
 }
}
X
echo create $?
echo

R(){ nft -f - <<X
delete element inet t lease { 127.0.0.1 . 443 }
add element inet t lease { 127.0.0.1 . 443 timeout 1400ms }
flush chain inet t alive
add rule inet t alive meta time < $((NOW+30)) counter accept
X
}
sleep .5; echo "-- renew live:"; time R; echo rc $?
sleep 1.6; echo "-- renew expired:"; R; echo rc $?
nft -j list table inet t | head -c 1800; echo; nft list table inet t
sleep 2.2; nft list set inet t ticket
lsmod | grep nft_'
