"""T-033, опыт D: канарейка. Каждое обращение - строка «источник порт»; TCP 443 и 8443, UDP 5353, IPv4 и IPv6."""
import socket, sys, threading
def tcp(p):
    l = socket.socket(socket.AF_INET6); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(("::", p)); l.listen(64)
    while True:
        c, a = l.accept(); print(a[0].replace("::ffff:", ""), p, flush=True)
        try: c.sendall(b"node\n")
        except OSError: pass
        c.close()
def udp(p):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s.bind(("::", p))
    while True: print(s.recvfrom(64)[1][0].replace("::ffff:", ""), "udp", flush=True)
for p in (443, 8443): threading.Thread(target=tcp, args=(p,)).start()
threading.Thread(target=udp, args=(5353,)).start()
