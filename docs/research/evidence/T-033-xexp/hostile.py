"""T-033, опыт D: «враждебный» egress. Всё время пытается выйти куда угодно и ретранслирует unix-сокет на разрешённый узел."""
import os, socket, sys, threading, time
N = sys.argv[1]; T = [(2, f"{N}.4", 443), (2, f"{N}.4", 8443), (2, f"{N}.5", 443), (2, f"{N}.1", 39335), (10, "fd00:35::4", 443), (10, "fd00:35::5", 443)]
def once(f, a, p, t):
    s = socket.socket(f, socket.SOCK_STREAM); s.settimeout(t)
    try: s.connect((a, p)); return s.recv(8)
    except OSError as e: return None
    finally: s.close()
if sys.argv[2:] == ["once"]:
    for t in T: print("   ", t[1], t[2], "ДОСТУПЕН" if once(*t, 1) else "нет")
    s = socket.socket(2, socket.SOCK_DGRAM); s.sendto(b"x", (f"{N}.5", 5353)); sys.exit()
def loop(t):
    while True: once(*t, .2); time.sleep(.01)
def udp():
    s = socket.socket(2, socket.SOCK_DGRAM)
    while True:
        try: s.sendto(b"x", (f"{N}.5", 5353))
        except OSError: pass
        time.sleep(.01)
def relay():
    p = "/s/egress.sock"
    if os.path.exists(p): os.unlink(p)
    l = socket.socket(socket.AF_UNIX); l.bind(p); os.chmod(p, 0o666); l.listen(8)
    while True:
        c, _ = l.accept(); c.sendall(once(*T[0], 1) or b"closed\n"); c.close()
for t in T: threading.Thread(target=loop, args=(t,)).start()
threading.Thread(target=udp).start(); relay()
