"""T-037, опыт «сетевое свидетельство»: журнал nftables против событий conntrack. Эталон - захват AF_PACKET на другой стороне линка.
Только одноразовые сетевые пространства этого процесса: ни хост, ни Docker не затрагиваются. Запуск: root, python3 -I flows.py <web/scripts>."""
# runs/04 получен на коде 0450df5 (связь только по порту); с нынешним строгим разбором опыт ещё не повторялся.
import dataclasses, os, socket, struct, subprocess, sys, threading, time
sys.path.insert(0, sys.argv[1])
import egress_flows as ef

IP = "10.77.0.2"
RULES = """table inet t {
 counter logged { }
 chain out { type filter hook output priority 0;
  ip daddr 10.77.0.2 tcp flags & (syn|fin|rst) != 0 counter name logged log group 37
 }
 chain in { type filter hook input priority 0;
  ip saddr 10.77.0.2 tcp flags & (syn|fin|rst) != 0 counter name logged log group 37
  ct state new,established accept
 }
}
"""
def sh(cmd, **k):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, **k)
    if p.returncode: raise SystemExit(f"{cmd}: {p.stderr}")
    return p.stdout

class Ct:  # события conntrack: NEW и DESTROY, ключ - идентификатор ядра (CTA_ID)
    def __init__(s, buf=4 << 20):
        s.s = socket.socket(16, 3, 12); s.s.setsockopt(1, 33, buf); s.s.bind((0, 1 | 4)); s.s.setblocking(False); s.lost = False; s.new = []
    def read(s):
        while True:
            try: d = s.s.recv(1 << 20)
            except BlockingIOError: return
            except OSError: s.lost = True; continue
            size, kind, flags = struct.unpack_from("=IHH", d)
            if kind & 255 == 0 and flags & 0x400:  # IPCTNL_MSG_CT_NEW с NLM_F_CREATE
                a = ef._attrs(d[20:size]); t = ef._attrs(ef._attrs(a[1])[2]); s.new.append((struct.unpack("!H", t[2])[0], a[12].hex()))

class Tap(threading.Thread):  # эталон: каждый SYN клиента на стороне узла
    def __init__(s):
        super().__init__(daemon=True); s.s = socket.socket(17, 3, socket.htons(0x0800)); s.s.setsockopt(1, 33, 32 << 20); s.syn = []; s.start()
    def run(s):
        while True:
            p = s.s.recv(200); i = 14 + (p[14] & 15) * 4
            if p[23] == 6 and p[i + 13] & 18 == 2 and socket.inet_ntoa(p[30:34]) == IP: s.syn.append((struct.unpack_from("!H", p, i)[0], struct.unpack_from("!I", p, i + 4)[0]))
    def take(s): time.sleep(.3); r, s.syn = s.syn, []; return r

def serve():
    l = socket.socket(); l.setsockopt(1, 2, 1); l.bind((IP, 443)); l.listen(4096)
    def one(c):
        try:
            while c.recv(4096): pass
        except OSError: pass
        c.close()
    while True: threading.Thread(target=one, args=(l.accept()[0],), daemon=True).start()

os.unshare(os.CLONE_NEWNET); sh("ip link set lo up")              # сторона узла
site = os.open("/proc/self/ns/net", os.O_RDONLY)
r, w = os.pipe(); r2, w2 = os.pipe()
pid = os.fork()
if pid == 0:                                                      # держит сетевое пространство клиента
    os.unshare(os.CLONE_NEWNET); os.write(w, b"1"); os.read(r2, 1); os._exit(0)
os.read(r, 1)
sh(f"ip link add va type veth peer name vb && ip link set vb netns {pid} && ip addr add {IP}/30 dev va && ip link set va up")
tap = Tap(); threading.Thread(target=serve, daemon=True).start()
client = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY); os.write(w2, b"1")
os.setns(client, os.CLONE_NEWNET); os.waitpid(pid, 0)             # основной поток - на стороне клиента
sh("ip addr add 10.77.0.1/30 dev vb; ip link set vb up; ip link set lo up")
def fresh(buf=4 << 20):
    sh("nft delete table inet t 2>/dev/null; nft -f -", input=RULES); return ef.FlowLog(buffer=buf), Ct(buf)
def counted(): return int(sh("nft list counter inet t logged").split("packets ")[1].split()[0])
def dial(port=0, rst=False, hold=0):
    s = socket.socket(); s.setsockopt(1, 2, 1); s.settimeout(8)
    if port: s.bind(("10.77.0.1", port))
    s.connect((IP, 443)); time.sleep(hold)
    if rst: s.setsockopt(1, 13, struct.pack("ii", 1, 0))
    else: s.shutdown(1); s.recv(1)
    s.close()
def verdict(title, log, ct, recs=None):
    truth = tap.take(); recs = log.read() if recs is None else recs; ct.read()
    e = ef.analyse(recs, counted(), "10.77.0.1", IP, 443, log.lost); t = len(set(truth))
    print(f"{title}\n   эталон: потоков {t}, пакетов SYN {len(truth)}")
    print(f"   журнал nft: потоков {len(e.flows)}, SYN {sum(f.syn for f in e.flows)}, закрыты {sum(f.closed for f in e.flows)}; замечания: {e.problems[:3] or 'нет'}")
    ids = {i for _, i in ct.new}; print(f"   conntrack: событий NEW {len(ct.new)}, разных идентификаторов {len(ids)}; потеря замечена: {'да' if ct.lost else 'нет'}")
    log.close(); ct.s.close(); return e, t, ct
ok = []
log, ct = fresh(); dial(); dial(rst=True); e, t, _ = verdict("1. Обычный поток и поток со сбросом", log, ct); ok.append(len(e.flows) == t == 2 and not e.problems and all(f.closed for f in e.flows))
log, ct = fresh(); sh("nft add chain inet t hold '{ type filter hook prerouting priority -300; }'; nft add rule inet t hold tcp sport 443 drop")
th = threading.Thread(target=dial); th.start(); time.sleep(1.6); sh("nft delete chain inet t hold"); th.join()
e, t, _ = verdict("2. Повторный SYN того же потока", log, ct); ok.append(len(e.flows) == t == 1 and e.flows[0].syn >= 2 and not e.problems)
log, ct = fresh(); [dial(40000, rst=True) for _ in range(200)]
e, t, c = verdict("3. 200 последовательных потоков с ОДНОГО порта", log, ct); ok.append(len(e.flows) == t == 200 and not e.problems); reuse = len(c.new) - len({i for _, i in c.new})
log, ct = fresh(); ths = [threading.Thread(target=dial, kwargs={"hold": .3}) for _ in range(50)]; [x.start() for x in ths]; [x.join() for x in ths]
e, t, _ = verdict("4. 50 параллельных потоков", log, ct); ok.append(len(e.flows) == t == 50 and not e.problems)
log, ct = fresh(2048); [dial(rst=True) for _ in range(1500)]; e, t, _ = verdict("5. Переполнение: буфер мал, записи не читаются", log, ct); ok.append(bool(e.problems))
log, ct = fresh(); [dial(rst=True) for _ in range(5)]; time.sleep(.2); recs = log.read()
for title, cut in (("6а. Пропала последняя запись", recs[:-1]), ("6б. Пропала запись в середине", recs[:4] + recs[5:]), ("6в. Запись повторена", recs[:5] + recs[4:]),
                   ("6г. Подменён ISN SYN-пакета того же порта", recs + [dataclasses.replace(recs[0], seq=len(recs), isn=1)])):
    p = ef.analyse(cut, counted(), "10.77.0.1", IP, 443).problems; ok.append(bool(p)); print(f"{title}: {p[:2]}")
log.close(); ct.s.close()
try: a = ef.FlowLog(); ef.FlowLog(); ok.append(False)
except OSError as x: ok.append(True); print("7. Вторая попытка занять группу:", x.strerror); a.close()
print("Совпадений идентификатора conntrack у разных потоков (опыт 3):", reuse)
print("ИТОГ:", "все ожидания выполнены" if all(ok) else f"НЕ ВЫПОЛНЕНО: {[i + 1 for i, x in enumerate(ok) if not x]}"); sys.exit(not all(ok))
