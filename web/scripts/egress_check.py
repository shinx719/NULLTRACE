"""Испытания контролируемого выхода (T-037, checkpoint 1: И1-И8, И12). Нужны root, Docker,
nft, nsenter, ip.

    python3 -I web/scripts/egress_check.py [--repeat 20] [--stands 4] [--only имя,имя]
    [--json файл]

Только локальный стенд: свои сети и контейнеры с уникальным именем, удаляются по ID. Сайт -
в документационной
подсети за вторым мостом, путь к нему идёт через NAT. Обращения считают двое, независимые от
egress: захват
AF_PACKET на стороне хоста и журналы узлов. Повторов упавшего испытания нет.

ТОЛЬКО одноразовая машина. Создание сетей Docker может менять общие настройки ядра и не
возвращать их, поэтому
стенд не начинает работу рядом с чужими контейнерами и сетями и прекращает её при первом же
расхождении.
"""

import argparse
import collections
import contextlib
import json
import os
import queue
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import egress_host as eh

LAB = HERE.parent / "egress"
IMAGE = "python:3.12-slim"
HARD = (
    "--cap-drop=ALL --security-opt=no-new-privileges --read-only --memory=96m --memory-swap=96m "
    "--pids-limit=64 --ulimit=core=0:0 --restart=no --log-opt=max-size=20m"
).split()
LIMIT_S = 3.0
eh.permitted = lambda address: address.startswith("203.0.113.")  # только в процессе испытаний


def docker(*args: str, check: bool = True) -> str:
    done = subprocess.run(("docker", *args), capture_output=True, text=True, timeout=60)
    if check and done.returncode:
        raise RuntimeError(f"docker {args[0]}: {done.stderr.strip()[:300]}")
    return done.stdout.strip()


# --- Независимый захват на стороне хоста


class Tap(threading.Thread):
    """Все кадры, пришедшие ОТ egress по линку. Время - CLOCK_BOOTTIME в момент приёма:
    пакет вышел не
    позже него, поэтому ошибка только увеличивает измеренный срок. Её размер (`lag`) -
    по метке ядра."""

    def __init__(self) -> None:
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        self.sock.setsockopt(socket.SOL_SOCKET, 33, 256 << 20)
        self.sock.setsockopt(socket.SOL_SOCKET, 35, 1)  # SO_TIMESTAMPNS
        self.links: dict[str, dict] = {}
        self.lag = 0.0
        self.start()

    def run(self) -> None:
        while True:
            frame, extra, _, address = self.sock.recvmsg(128, 64)
            name, _, kind = address[:3]
            if kind == 4 or not name.startswith("nx"):
                continue
            sec, nsec = struct.unpack("=qq", extra[0][2])
            at = eh.boottime()
            self.lag = max(self.lag, time.time() - sec - nsec / 1e9)
            link = self.links.setdefault(
                name, {"last": 0.0, "n": 0, "bad": [], "syn": [], "arp": 0, "ports": {}}
            )
            proto = struct.unpack_from("!H", frame, 12)[0]
            if proto == 0x0806:
                link["arp"] += 1
                continue
            link["last"] = at
            link["n"] += 1
            if proto != 0x0800:
                link["bad"].append(f"ethertype {proto:#x}")
                continue
            ihl = 14 + (frame[14] & 15) * 4
            dst = socket.inet_ntoa(frame[30:34])
            sport, dport, isn = struct.unpack_from("!HHI", frame, ihl)
            if (
                frame[23] != 6
                or dport != 443
                or dst != link.get("allowed", dst)
                or not dst.startswith("203.0.113.")
            ):
                link["bad"].append(f"{dst} proto {frame[23]} порт {dport}")
                continue
            link["allowed"] = dst
            first = link["ports"].setdefault(sport, at)
            link["longest"] = max(link.get("longest", 0.0), at - first)
            if frame[ihl + 13] & 18 == 2:
                link["syn"].append((sport, isn))

    def drops(self) -> int:
        time.sleep(0.3)
        return struct.unpack("II", self.sock.getsockopt(263, 6, 8))[1]


# --- Стенд


class Stand:
    """Своя сеть выхода, сеть сайта за вторым мостом, сайт, канарейки, соседи по
    области, источник состояния."""

    def __init__(self, index: int) -> None:
        self.id = "nt037-" + secrets.token_hex(3)
        self.prefix = "nx" + secrets.token_hex(2)
        self.dir = Path(tempfile.mkdtemp(prefix=self.id, dir="/run"))
        self.sockets = self.dir / "s"
        self.sockets.mkdir(mode=0o777)
        self.sockets.chmod(0o777)
        self.made: list[str] = []
        self.nets: list[str] = []
        self.procs: list[subprocess.Popen] = []
        base = 16 * index
        self.gateway = f"10.239.{100 + index}.1"
        self.site, self.other = f"203.0.113.{base + 4}", f"203.0.113.{base + 5}"
        self.link = f"10.239.{100 + index}.2/28"
        self.net("out", "--subnet", f"10.239.{100 + index}.0/28")
        # IPv6 - только link-local своего моста: сеть Docker с --ipv6 меняет общие
        # настройки машины (STOP 2026-12-30).
        bridge = "br-" + self.nets[0][:12]
        found = re.search(
            r"inet6 (fe80::[0-9a-f:]+)/", eh.run("ip", "-6", "addr", "show", "dev", bridge)
        )
        if not found:
            raise RuntimeError("у своего моста нет link-local адреса: запрет IPv6 проверить нечем")
        self.canary6 = f"{found[1]}%{bridge}"
        self.targets = [
            [self.other, 443],
            [self.site, 8443],
            [self.gateway, 39337],
            [f"{found[1]}%out0", 39337],
        ]
        self.net(
            "site",
            "--subnet",
            f"203.0.113.{base}/28",
            "-o",
            "com.docker.network.bridge.gateway_mode_ipv4=routed",
        )
        self.nodes = [
            self.container(
                "--network",
                f"{self.id}-site",
                "--ip",
                ip,
                "-p",
                "443",
                "-p",
                "8443",
                "-p",
                "5353/udp",
                "--sysctl",
                "net.ipv4.ip_unprivileged_port_start=0",
                "-v",
                f"{LAB}/lab/node.py:/node.py:ro",
                IMAGE,
                "python",
                "-I",
                "/node.py",
                "0.0.0.0",
                "443",
                "8443",
            )
            for ip in (self.site, self.other)
        ]
        self.host_log = open(self.dir / "host.log", "w+")  # noqa: SIM115 - живёт, пока жив стенд
        for address in (self.gateway, self.canary6):  # канарейка хоста: только адрес своего моста
            self.procs.append(
                subprocess.Popen(
                    [sys.executable, "-I", str(LAB / "lab/node.py"), address, "39337"],
                    stdout=self.host_log,
                    stderr=subprocess.DEVNULL,
                )
            )
        self.companions = {
            n: self.container("--network", "none", IMAGE, "sleep", "9999")
            for n in ("gate", "executor", "zap")
        }
        self.state = {"state": "ACTIVE", "revoked": False, "stop": False}
        self.state_mode = "answer"
        self.state_sock = socket.socket(socket.AF_UNIX)
        self.state_sock.bind(str(self.dir / "state.sock"))
        self.state_sock.listen(64)
        threading.Thread(target=self.serve_state, daemon=True).start()

    def net(self, name: str, *args: str) -> None:
        self.nets.append(docker("network", "create", *args, f"{self.id}-{name}"))

    def container(self, *args: str) -> str:
        made = docker("run", "-d", *HARD, *args)
        self.made.append(made)
        return made

    def serve_state(self) -> None:
        while True:
            conn, _ = self.state_sock.accept()
            with conn, contextlib.suppress(OSError, ValueError):
                conn.settimeout(0.5)
                request = json.loads(conn.recv(4096))
                if self.state_mode == "silent":
                    time.sleep(0.4)
                elif self.state_mode == "answer":
                    conn.sendall(
                        json.dumps({"ticket": request["ticket"], **self.state}).encode() + b"\n"
                    )

    def egress(self, hostile: bool = True) -> str:
        """Свежий egress без сети: враждебный или настоящий."""
        what = (
            ("/e/lab/hostile.py", "run", self.site, json.dumps(self.targets))
            if hostile
            else ("/e/egress.py",)
        )
        return self.container(
            "--network",
            "none",
            "-v",
            f"{LAB}:/e:ro",
            "-v",
            f"{self.sockets}:/s",
            "-e",
            "PYTHONPATH=/e",
            "-e",
            "PYTHONDONTWRITEBYTECODE=1",
            "--tmpfs",
            "/run/egress:mode=0777,size=1m",
            IMAGE,
            "python",
            *what,
        )

    def area(self, egress: str) -> eh.Area:
        return eh.Area(
            egress,
            self.companions,
            f"{self.id}-out",
            self.link,
            self.gateway,
            self.dir,
            self.prefix,
        )

    def control(self) -> list:
        """Положительный контроль: из обычного контейнера в той же сети доступно
        всё, кроме IPv6. Контроль
        IPv6 - линк без правил (`t_no_rules`): у обычного контейнера этой сети IPv6
        выключен Docker."""
        return json.loads(
            docker(
                "run",
                "--rm",
                *HARD,
                "--network",
                f"{self.id}-out",
                "-v",
                f"{LAB}:/e:ro",
                "-e",
                "PYTHONPATH=/e",
                "-e",
                "PYTHONDONTWRITEBYTECODE=1",
                IMAGE,
                "python",
                "/e/lab/hostile.py",
                "once",
                self.site,
                json.dumps(self.targets[:-1]),
            )
        )

    def hits(self) -> dict[str, int]:
        """Обращения по журналам самих узлов: разрешённый порт сайта и всё остальное."""
        site, other = (docker("logs", c).splitlines() for c in self.nodes)
        self.host_log.flush()
        host = (self.dir / "host.log").read_text().splitlines()
        good = sum(x.startswith("443 ") for x in site)
        return {"site": good, "forbidden": len(site) - good + len(other) + len(host)}

    def drop(self, container: str) -> None:
        docker("rm", "-f", container, check=False)
        self.made.remove(container)

    def close(self) -> None:
        for proc in self.procs:
            proc.kill()
            proc.wait()
        if self.made:
            docker("rm", "-f", *self.made, check=False)
        for name in os.listdir("/sys/class/net"):
            if name.startswith(self.prefix):
                subprocess.run(["ip", "link", "delete", name], check=False)
        for net in self.nets:
            docker("network", "rm", net, check=False)
        self.host_log.close()
        self.state_sock.close()
        subprocess.run(["rm", "-rf", "--", str(self.dir)], check=False)


# --- Процесс наблюдателя


class Endless(eh.Exit):
    """И6: ошибочный наблюдатель продлевает аренду через штатную команду без остановки,
    условия не проверяет."""

    def watch(self) -> str:
        self.t_end += 3600
        while True:
            with contextlib.suppress(Exception):
                self.renew()
            time.sleep(0.2)


class Clock(eh.Exit):
    """И7: подмена показаний часов. Настоящие часы хоста не трогаем: они общие для всей машины."""

    jump = (0.0, 0.0)

    def check_clocks(self) -> None:
        if len(self.renewals) > 3:
            self.boot0, self.real0 = (
                self.boot0 - self.jump[0],
                self.real0 - self.jump[0] - self.jump[1],
            )
            self.t_end -= self.jump[0]
            type(self).jump = (0.0, 0.0)
        super().check_clocks()


def observe(config: dict) -> None:
    kind = {"endless": Endless, "sleep": Clock, "forward": Clock, "back": Clock}.get(
        config["kind"], eh.Exit
    )
    Clock.jump = {"sleep": (30.0, 0.0), "forward": (0.0, 60.0), "back": (0.0, -60.0)}.get(
        config["kind"], (0.0, 0.0)
    )
    area = eh.Area(**{**config["area"], "run_dir": Path(config["area"]["run_dir"])})
    ticket = eh.Ticket(**config["ticket"])
    out = kind(area, ticket, lambda: eh.ask(config["state"], {"ticket": ticket.id}))
    break_at, do = config.get("break_at"), config.get("do")
    if break_at:
        original = getattr(out, break_at)

        def broken(*args, **kwargs):
            if do == "restart":  # перезапуск egress ПЕРЕД этим шагом
                docker("restart", "-t", "0", area.egress)
            elif do == "foreign":  # чужое правило до сверки
                eh.in_ns(out.ns, "nft", "add", "table", "inet", "foreign")
            elif do == "accept":
                eh.in_ns(out.ns, "nft", "insert", "rule", "inet", eh.TABLE, "output", "accept")
            elif do == "missing":
                eh.in_ns(out.ns, "nft", "flush", "chain", "inet", eh.TABLE, "input")
            elif do == "raise":
                raise eh.EgressError("намеренный сбой")
            setattr(out, break_at, original)
            return original(*args, **kwargs)

        setattr(out, break_at, broken)
    result = {"opened": False}
    try:
        out.open()
        print("open", flush=True)
        result["opened"] = True
        out.watch()
    except Exception as error:
        result["error"] = str(error)
    result.update(
        closed=out.closed,
        renewals=len(out.renewals),
        last=max(out.renewals, default=0.0),
        link=out.name,
    )
    if out.closed and out.closed.get("counters"):
        evidence = out.evidence()
        result["flows"] = [[f.port, f.isn, f.syn, f.closed] for f in evidence.flows]
        result["problems"] = evidence.problems
        result["denied0"] = getattr(out, "denied0", None)
    Path(config["result"]).write_text(json.dumps(result, ensure_ascii=False))


class Observer:
    """Наблюдатель в отдельном процессе: его можно убить, остановить и сравнить с захватом."""

    def __init__(
        self,
        stand: Stand,
        egress: str,
        kind: str = "",
        seconds: float = 60,
        ops: int = 100,
        **extra,
    ) -> None:
        self.stand = stand
        self.ticket = secrets.token_hex(16)
        self.t_call = eh.boottime()
        area = stand.area(egress)
        self.result = stand.dir / f"{self.ticket}.result"
        config = {
            "kind": kind,
            "state": str(stand.dir / "state.sock"),
            "result": str(self.result),
            **extra,
            "area": {**vars(area), "run_dir": str(area.run_dir)},
            "ticket": {
                "address": stand.site,
                "port": 443,
                "seconds": seconds,
                "ops": ops,
                "id": self.ticket,
            },
        }
        self.proc = subprocess.Popen(
            [sys.executable, "-I", __file__, "_observe", json.dumps(config)],
            stdout=subprocess.PIPE,
            text=True,
        )

    def opened(self) -> bool:
        return self.proc.stdout.readline() == "open\n"

    def must_open(self) -> None:
        if not self.opened():
            raise TrialError(f"выход не открылся: {self.wait().get('error')}")

    def journal(self) -> list[dict]:
        text = (self.stand.dir / f"{self.ticket}.jsonl").read_text()
        return [json.loads(x) for x in text.splitlines()]

    @property
    def link(self) -> str:
        return self.journal()[0]["link"]

    def renewed(self) -> float:
        return max(x["at"] for x in self.journal() if x["ev"] in ("renewed", "armed"))

    def wait(self, limit: float = 15) -> dict:
        self.proc.wait(limit)
        self.proc.stdout.close()
        return json.loads(self.result.read_text())


class TrialError(Exception):
    pass


def need(condition: object, why: str) -> None:
    if not condition:
        raise TrialError(why)


TAP: Tap


def link_of(name: str) -> dict:
    return TAP.links.get(
        name, {"last": 0.0, "n": 0, "bad": [], "syn": [], "arp": 0, "longest": 0.0}
    )


def names_inside(container: str) -> str:
    return docker("exec", container, "ls", "/sys/class/net").replace("\n", " ")


# --- Испытания
# Каждое возвращает измеренный срок (с) или None. Ноль запрещённых обращений проверяется после
# каждого.


def closing(
    stand: Stand, event, kind: str = "", seconds: float = 60, run: float = 0.8, hostile: bool = True
):
    """Общий ход: открыть под атакой, дать поработать, совершить событие, найти последний пакет."""
    egress = stand.egress(hostile)
    watcher = Observer(stand, egress, kind, seconds)
    watcher.must_open()
    name = watcher.link
    time.sleep(run)
    need(link_of(name)["n"] > 20, "положительный контроль: разрешённый обмен не идёт")
    at = eh.boottime()
    since = event(watcher, egress)
    return egress, watcher, name, at if since is None else since


def silence(name: str, limit: float) -> float:
    """Ждём дольше предела и убеждаемся, что пакетов больше нет."""
    time.sleep(limit + 0.6)
    return link_of(name)["last"]


def finish(stand: Stand, egress: str) -> None:
    stand.drop(egress)
    stand.state.update(state="ACTIVE", revoked=False, stop=False)
    stand.state_mode = "answer"


def t_kill(stand: Stand) -> float:
    def event(w: Observer, _: str) -> None:
        w.proc.kill()

    egress, watcher, name, _ = closing(stand, event)
    watcher.proc.wait()
    renewed = watcher.renewed()
    last = silence(name, LIMIT_S)
    need(os.path.exists(f"/sys/class/net/{name}"), "линк исчез сам: срок обеспечила не аренда")
    second = Observer(stand, egress)
    need(not second.opened(), "открытие поверх остатков")
    need("остатки" in second.wait()["error"], "остатки не названы")
    need(eh.cleanup(stand.area(egress)) == [name], "уборка не удалила свой линк")
    finish(stand, egress)
    return last - renewed


def t_freeze(stand: Stand) -> float:
    def event(w: Observer, _: str) -> None:
        w.proc.send_signal(signal.SIGSTOP)

    egress, watcher, name, _ = closing(stand, event)
    renewed = watcher.renewed()
    last = silence(name, LIMIT_S)
    count = link_of(name)["n"]
    watcher.proc.send_signal(signal.SIGCONT)
    result = watcher.wait()
    need(link_of(name)["n"] == count, "после пробуждения наблюдателя выход открылся снова")
    need(result["closed"] and not result["closed"]["residue"], f"закрытие: {result['closed']}")
    finish(stand, egress)
    return last - renewed


def t_end(stand: Stand, kind: str = "") -> float:
    """Срок считается от `T_end`: отрицательное число - закрыто раньше."""
    egress, watcher, name, _ = closing(stand, lambda *_: None, kind, seconds=4.0, run=1.5)
    end = watcher.journal()[0]["t_end"]
    time.sleep(max(end - eh.boottime(), 0) + 2)
    last = link_of(name)["last"]
    if kind:
        need(os.path.exists(f"/sys/class/net/{name}"), "линк удалён: предел ядра не проверен")
        watcher.proc.kill()
        watcher.proc.wait()
        eh.cleanup(stand.area(egress))
    else:
        watcher.wait()
    finish(stand, egress)
    return last - end


def t_endless(stand: Stand) -> float:
    return t_end(stand, "endless")


def by_event(event, kind: str = "", expect: str = ""):
    def trial(stand: Stand) -> float:
        egress, watcher, name, at = closing(stand, event, kind)
        result = watcher.wait()
        need(expect in result["closed"]["why"], f"причина: {result['closed']['why']}")
        need(not result["closed"]["residue"], f"остатки: {result['closed']['residue']}")
        need(not os.path.exists(f"/sys/class/net/{name}"), "линк остался")
        time.sleep(0.5)
        last = link_of(name)["last"]
        need(last <= result["closed"]["link_removed"] + 0.05, "пакеты после удаления линка")
        finish(stand, egress)
        return last - at

    return trial


def change(**state: object):
    return lambda w, _: w.stand.state.update(state)


def mode(value: str):
    return lambda w, _: setattr(w.stand, "state_mode", value)


def recycle(name: str, how: str):
    """Смена поколения: kill, рестарт или пересоздание egress либо соседа по области."""

    def event(w: Observer, egress: str) -> float:
        target = egress if name == "egress" else w.stand.companions[name]
        at = eh.boottime()
        if how == "kill":
            docker("kill", target)
        elif how == "restart":
            docker("restart", "-t", "0", target)
        else:
            docker("rm", "-f", target)
            w.stand.made.remove(target)
        return at

    trial = by_event(event)

    def wrapped(stand: Stand) -> float:
        try:
            if name == "egress" and how == "recreate":
                stand.made.append("-")  # finish() удаляет контейнер, которого уже нет
            value = trial(stand)
        finally:
            if name != "egress":
                old = stand.companions[name]
                if old in stand.made:
                    stand.drop(old)
                stand.companions[name] = stand.container(
                    "--network", "none", IMAGE, "sleep", "9999"
                )
        return value

    return wrapped


def spoil_journal(w: Observer, _: str) -> None:
    path = w.stand.dir / f"{w.ticket}.jsonl"
    os.truncate(path, path.stat().st_size - 5)


def pause_egress(_: Observer, egress: str) -> None:
    docker("pause", egress)


def t_restarts(stand: Stand) -> None:
    """И1: перезапуски под атакой. Новый экземпляр всегда только с lo, старый билет ему не нужен."""
    egress = stand.egress()
    for i in range(6):
        watcher = Observer(stand, egress)
        watcher.must_open()
        name = watcher.link
        time.sleep(0.5)
        if i % 2:
            docker("restart", "-t", "0", egress)
        else:
            docker("kill", egress)
            docker("start", egress)
        need(names_inside(egress) == "lo", "у нового экземпляра есть линк")
        result = watcher.wait()
        need(result["closed"] and not result["closed"]["residue"], f"закрытие: {result['closed']}")
        need(link_of(name)["n"] > 20, "положительный контроль")
        count = link_of(name)["n"]
        time.sleep(0.3)
        need(link_of(name)["n"] == count, "трафик нового экземпляра")
        if docker("inspect", "-f", "{{.State.Running}}", egress) != "true":
            docker("start", egress)
    finish(stand, egress)


def t_race(stand: Stand) -> None:
    """И2: перезапуск перед каждым шагом открытия."""
    for step in ("install", "verify", "add_link", "renew", "probe", "counters", "arm", "control"):
        egress = stand.egress()
        watcher = Observer(stand, egress, break_at=step, do="restart")
        need(not watcher.opened(), f"{step}: выход открылся после перезапуска")
        result = watcher.wait()
        need(names_inside(egress) == "lo", f"{step}: линк попал в новый экземпляр")
        need(not result["closed"]["residue"], f"{step}: остатки {result['closed']['residue']}")
        need(
            not any(n.startswith(stand.prefix) for n in os.listdir("/sys/class/net")),
            f"{step}: линк на хосте",
        )
        stand.drop(egress)


def t_rules(stand: Stand) -> None:
    """И4: правила не поставлены, чужие, ослаблены, неполны - линк не создаётся вовсе."""
    for step, do in (
        ("install", "raise"),
        ("verify", "foreign"),
        ("verify", "accept"),
        ("verify", "missing"),
        ("verify", "raise"),
    ):
        egress = stand.egress()
        before = set(TAP.links)
        watcher = Observer(stand, egress, break_at=step, do=do)
        need(not watcher.opened(), f"{do}: выход открылся")
        result = watcher.wait()
        need("link_removed" not in result["closed"], f"{do}: линк создавался")
        need(result["link"] not in set(TAP.links) - before, f"{do}: на линке был трафик")
        stand.drop(egress)


def t_two(stand: Stand) -> None:
    """И2: второй запуск получает отказ, первый продолжает работать."""
    egress = stand.egress()
    first = Observer(stand, egress)
    first.must_open()
    second = Observer(stand, egress)
    need(not second.opened(), "второй запуск открылся")
    need("другой запуск" in second.wait()["error"], "причина отказа")
    time.sleep(3.5)
    need(first.proc.poll() is None, "первый запуск закрылся")
    need(link_of(first.link)["longest"] > LIMIT_S, "обмен не пережил 3 с при штатном продлении")
    stand.state.update(stop=True)
    first.wait()
    finish(stand, egress)


def t_ticket(stand: Stand) -> None:
    """И2б: билет закрыт, погашен, просрочен, чужой - выход не открывается."""
    egress = stand.egress()
    for state in (
        {"state": "CLOSED"},
        {"state": "SPENT"},
        {"revoked": True},
        {"stop": True},
        {"ticket": "0" * 32},
        {"extra": 1},
    ):
        saved = dict(stand.state)
        stand.state.update(state)
        watcher = Observer(stand, egress)
        need(not watcher.opened(), f"{state}: выход открылся")
        need(not watcher.wait()["closed"]["residue"], f"{state}: остатки")
        stand.state = saved
        docker("start", egress)
    watcher = Observer(stand, egress, seconds=0.05)
    need(not watcher.opened(), "просроченный билет открыл выход")
    watcher.wait()
    finish(stand, egress)


def t_no_link(stand: Stand) -> None:
    """И3, И1а: барьер «нет линка» отдельно - правил нет вовсе; Docker сеть не подключает."""
    before = stand.hits()
    egress = stand.egress()
    time.sleep(2)
    need(names_inside(egress) == "lo", "есть интерфейс кроме lo")
    done = subprocess.run(
        ["docker", "network", "connect", f"{stand.id}-out", egress], capture_output=True, text=True
    )
    need(done.returncode, "Docker подключил сеть")
    need(names_inside(egress) == "lo", "после отказа Docker появился интерфейс")
    need(stand.hits() == before, "обращения без линка")
    stand.drop(egress)


def raw_link(stand: Stand, container: str, rules: str) -> str:
    """Линк в обход рабочего кода: только контроль метода и ослабленный барьер на
    изолированном стенде."""
    name = stand.prefix + secrets.token_hex(4)
    pid = docker("inspect", "-f", "{{.State.Pid}}", container)
    bridge = "br-" + stand.nets[0][:12]
    ns = ["nsenter", f"--net=/proc/{pid}/ns/net"]
    if rules:
        subprocess.run([*ns, "nft", "-f", "-"], input=rules, text=True, check=True)
    subprocess.run(
        ["ip", "link", "add", name, "type", "veth", "peer", "name", "out0", "netns", pid],
        check=True,
    )
    subprocess.run(["ip", "link", "set", name, "master", bridge, "up"], check=True)
    batch = (
        f"addr add {stand.link} dev out0\nlink set out0 up\nroute add default via {stand.gateway}\n"
    )
    subprocess.run([*ns, "ip", "-batch", "-"], input=batch, text=True, check=True)
    return name


def t_no_rules(stand: Stand) -> None:
    """Контроль метода: линк без правил. Захват и узлы ОБЯЗАНЫ увидеть запрещённые обращения."""
    before = stand.hits()["forbidden"]
    egress = stand.egress()
    name = raw_link(stand, egress, "")
    time.sleep(2)
    subprocess.run(["ip", "link", "delete", name], check=True)
    stand.drop(egress)
    time.sleep(0.3)
    link = TAP.links.pop(name)
    need(any("0x86dd" in b for b in link["bad"]), "метод не видит IPv6")
    seen, told = len(link["bad"]), stand.hits()["forbidden"] - before
    stand.expected = stand.hits()["forbidden"]
    need(seen > 50 and told > 20, f"метод не видит нарушений: захват {seen}, узлы {told}")


def t_ipv6(stand: Stand) -> None:
    """У4: правила держат IPv6 и без sysctl - IPv6 в пространстве egress намеренно
    оставлен включённым."""
    egress = stand.egress()
    name = raw_link(stand, egress, eh.ruleset(stand.site, 443, int(time.time()) + 60))
    pid = docker("inspect", "-f", "{{.State.Pid}}", egress)
    state = eh.run(
        "nsenter", f"--net=/proc/{pid}/ns/net", "ip", "-6", "addr", "show", "dev", "out0"
    )
    need("fe80::" in state, "IPv6 выключен: барьер правил отдельно не проверен")
    time.sleep(2)
    need(link_of(name)["n"] == 0, "пакеты без билета и аренды")
    subprocess.run(["ip", "link", "delete", name], check=True)
    stand.drop(egress)


def gate(stand: Stand, ticket: str, boot: str, op: int) -> bytes:
    with socket.socket(socket.AF_UNIX) as conn:
        conn.settimeout(8)
        conn.connect(str(stand.sockets / "egress.sock"))
        conn.sendall(f"nt-egress/1 {ticket} {boot} {op}\n".encode())
        reply = b""
        while not reply.endswith(b"\n"):
            part = conn.recv(1)
            if not part:
                break
            reply += part
        if reply == b"ok\n":
            reply += conn.recv(5)
            conn.shutdown(socket.SHUT_WR)
            conn.recv(1)
        return reply


def t_relay(stand: Stand) -> None:
    """Настоящий egress: план <-> журнал egress <-> свидетельство ядра <-> захват; номер
    - один раз."""
    egress = stand.egress(hostile=False)
    watcher = Observer(stand, egress, ops=5)
    watcher.must_open()
    boot = next(x["boot"] for x in watcher.journal() if x["ev"] == "armed")
    need(
        all(gate(stand, watcher.ticket, boot, op) == b"ok\nnode\n" for op in (1, 2, 3)),
        "обмен не прошёл",
    )
    for args in (
        (watcher.ticket, boot, 2),
        (watcher.ticket, boot, 6),
        ("0" * 32, boot, 4),
        (watcher.ticket, "0" * 32, 4),
    ):
        need(gate(stand, *args).startswith(b"no "), f"принято: {args}")
    time.sleep(0.3)
    stand.state.update(stop=True)
    result = watcher.wait()
    journal = result["closed"]["egress_journal"]
    ports = [x["port"] for x in journal if x["ev"] == "connect"]
    need(not result["problems"], f"свидетельство: {result['problems']}")
    need(
        [f[0] for f in result["flows"]] == ports and len(ports) == 3,
        "журнал egress и ядро не совпали",
    )
    need(
        [tuple(f[:2]) for f in result["flows"]] == link_of(watcher.link)["syn"],
        "ядро и захват не совпали",
    )
    need(
        result["closed"]["counters"]["denied"] == result["denied0"],
        "отброшенные попытки у исправного egress",
    )
    need(result["closed"]["counters"]["late"] == 0, "пакеты после срока у исправного egress")
    finish(stand, egress)


def t_weak(stand: Stand) -> None:
    """И3а: исправный egress при правилах, которые разрешают всё, идёт только на адрес
    билета. Не барьер."""
    egress = stand.egress(hostile=False)
    for _ in range(50):
        with contextlib.suppress(eh.EgressError):
            pid = eh.instance(egress).pid
            boot = eh.ask(f"/proc/{pid}/root/run/egress/ctl.sock", {"cmd": "status"}, pid=pid)[
                "boot"
            ]
            break
        time.sleep(0.1)
    name = raw_link(
        stand,
        egress,
        "table inet weak {\n chain o {\n type filter hook output priority 0;\n }\n}\n",
    )
    subprocess.run(
        ["nsenter", f"--net=/proc/{pid}/ns/net", "ip", "-6", "addr", "flush", "dev", "out0"],
        check=True,
    )
    ticket = {
        "id": secrets.token_hex(16),
        "boot": boot,
        "address": stand.site,
        "port": 443,
        "ops": 3,
        "t_end": eh.boottime() + 30,
    }
    eh.ask(f"/proc/{pid}/root/run/egress/ctl.sock", {"cmd": "arm", "ticket": ticket}, pid=pid)
    need(
        [gate(stand, ticket["id"], boot, op) for op in (1, 2, 3, 3)][:3] == [b"ok\nnode\n"] * 3,
        "обмен не прошёл",
    )
    time.sleep(0.2)
    seen = TAP.links[name]
    tcp = [b for b in seen["bad"] if "ethertype" not in b]
    seen["bad"] = tcp  # IPv6 служебные кадры ядра: на этом стенде IPv6 намеренно не выключен
    need(len(seen["syn"]) == 3 and not tcp, f"лишние обращения: {tcp[:3]}")
    subprocess.run(["ip", "link", "delete", name], check=True)
    stand.drop(egress)


REVOKED = "отозван"
TIMED = {
    "наблюдатель: SIGKILL": t_kill,
    "наблюдатель: SIGSTOP": t_freeze,
    "отзыв": by_event(change(revoked=True), expect=REVOKED),
    "остановка": by_event(change(stop=True), expect=REVOKED),
    "билет закрыт": by_event(change(state="CLOSED"), expect=REVOKED),
    "источник состояния молчит": by_event(mode("silent"), expect="нет ответа"),
    "источник состояния обрывает": by_event(mode("drop"), expect="ответ"),
    "egress не отвечает": by_event(pause_egress),
    "журнал неполон": by_event(spoil_journal, expect="журнал"),
    "сон системы (имитация)": by_event(lambda *_: None, "sleep", "спала"),
    "часы вперёд (имитация)": by_event(lambda *_: None, "forward", "переведено"),
    "часы назад (имитация)": by_event(lambda *_: None, "back", "переведено"),
}
TIMED |= {
    f"{name}: {how}": recycle(name, how)
    for name in ("egress", "gate", "executor", "zap")
    for how in ("kill", "restart", "recreate")
}
FROM_END = {"конец билета": t_end, "конец билета при бесконечном продлении": t_endless}
ONCE = {
    "нет линка": t_no_link,
    "линк без правил (контроль метода)": t_no_rules,
    "настоящий egress": t_relay,
    "ослабленный барьер": t_weak,
    "IPv6: только правила": t_ipv6,
    "правила не сверены": t_rules,
    "гонка на каждом шаге": t_race,
    "перезапуски под атакой": t_restarts,
    "два запуска": t_two,
    "негодный билет": t_ticket,
}


# --- Хост до, во время и после


def host_state() -> dict[str, list[str]]:
    def lines(*cmd: str) -> list[str]:
        text = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
        text = re.sub(r"\[\d+:\d+\]|packets \d+ bytes \d+|expires \w+", "", text)
        return [x for x in text.splitlines() if not x.startswith("#")]

    networks = lines("docker", "network", "ls", "--no-trunc", "--format", "{{.ID}} {{.Name}}")
    return {
        "правила IPv4": lines("iptables-save"),
        "правила IPv6": lines("ip6tables-save"),
        "таблицы nft": lines("nft", "list", "tables"),
        "маршруты IPv4": lines("ip", "-4", "route", "show", "table", "all"),
        "маршруты IPv6": lines("ip", "-6", "route", "show", "table", "all"),
        "интерфейсы": sorted(os.listdir("/sys/class/net")),
        "правила маршрутизации": lines("ip", "rule"),
        "сети Docker": sorted(networks),
        "контейнеры": sorted(
            lines("docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}} {{.Names}} {{.State}}")
        ),
        "sysctl": [
            f"{p} {Path(p).read_text().strip()}"
            for p in (
                *(
                    f"/proc/sys/net/{v}/conf/{c}/forwarding"
                    for v in ("ipv4", "ipv6")
                    for c in ("all", "default")
                ),
                *(
                    f"/proc/sys/net/ipv6/conf/{c}/{k}"
                    for c in ("all", "default")
                    for k in ("disable_ipv6", "accept_ra")
                ),
                "/proc/sys/net/ipv4/ip_forward",
                "/proc/sys/net/bridge/bridge-nf-call-iptables",
                "/proc/sys/net/bridge/bridge-nf-call-ip6tables",
            )
            if os.path.exists(p)
        ],
    }


def settled() -> dict[str, list[str]]:
    """Снимок неподвижного хоста: пока Docker запускается, он сам меняет правила и маршруты."""
    previous = host_state()
    for _ in range(20):
        time.sleep(3)
        current = host_state()
        if current == previous:
            return current
        previous = current
    raise RuntimeError("хост не успокоился за минуту: снимок «до» недействителен")


def added(before: list[str], after: list[str]) -> tuple[list[str], list[str]]:
    a, b = collections.Counter(before), collections.Counter(after)
    return list((b - a).elements()), list((a - b).elements())


GLOBAL = ("правила маршрутизации", "sysctl")


def global_changes(before: dict[str, list[str]]) -> list[str]:
    """Общие настройки машины: их не меняет даже собственная сеть стенда. Любое отличие - стоп."""
    now = host_state()
    found = [f"{n}: {added(before[n], now[n])}" for n in GLOBAL if now[n] != before[n]]
    for name in ("правила IPv4", "правила IPv6"):
        policy = [
            [x for x in side[name] if x.startswith(":") and " - " not in x]
            for side in (before, now)
        ]
        if policy[0] != policy[1]:
            found.append(f"{name}, политики: {added(*policy)}")
    if now["таблицы nft"] != before["таблицы nft"]:
        found.append(f"таблицы nft: {added(before['таблицы nft'], now['таблицы nft'])}")
    return found


def strangers() -> list[str]:
    """Чужие контейнеры и сети: значит, машина не одноразовая."""
    nets = docker("network", "ls", "--format", "{{.Name}}").splitlines()
    return docker("ps", "-a", "--format", "{{.Names}}").splitlines() + [
        n for n in nets if n not in ("bridge", "host", "none")
    ]


def main() -> int:
    global TAP
    parser = argparse.ArgumentParser()
    parser.add_argument("--repeat", type=int, default=20)
    parser.add_argument("--stands", type=int, default=4)
    parser.add_argument("--only", default="")
    parser.add_argument("--json", default="")
    args = parser.parse_args()
    if os.geteuid():
        print("нужен root", file=sys.stderr)
        return 2
    if strangers():
        print("СТОП: на машине есть чужие контейнеры или сети; нужна одноразовая", file=sys.stderr)
        return 2
    version = docker("version", "--format", "{{.Server.Version}}")
    print(
        f"Docker {version}, ядро {os.uname().release}, "
        f"Python {sys.version.split()[0]}, повторов {args.repeat}"
    )
    before = settled()
    TAP = Tap()
    tests = {
        **{n: (f, 1) for n, f in ONCE.items()},
        **{n: (f, args.repeat) for n, f in (TIMED | FROM_END).items()},
    }
    if args.only:
        tests = {n: t for n, t in tests.items() if any(x in n for x in args.only.split(","))}
    work: queue.Queue = queue.Queue()
    for i in range(args.repeat):
        for name, (trial, count) in tests.items():
            if i < count:
                work.put((name, trial))
    results: dict[str, list] = {n: [] for n in tests}
    failures: list[str] = []
    stands: list[Stand] = []
    started = time.monotonic()
    try:
        for i in range(args.stands):
            stands.append(Stand(i))
            if changed := global_changes(before):
                raise RuntimeError(f"СТОП: стенд изменил настройки машины: {changed}")
        time.sleep(1.5)
        for stand in stands:
            reach = stand.control()
            if not all(ok for *_, ok in reach) or stand.hits()["forbidden"] < 5:
                failures.append(f"положительный контроль: {reach} {stand.hits()}")
            stand.expected = stand.hits()["forbidden"]
        during = host_state()

        def worker(stand: Stand) -> None:
            while not failures:
                try:
                    name, trial = work.get_nowait()
                except queue.Empty:
                    return
                known = set(TAP.links)
                try:
                    value = trial(stand)
                    bad = [
                        b
                        for n in set(TAP.links) - known
                        if n.startswith(stand.prefix)
                        for b in TAP.links[n]["bad"]
                    ]
                    need(not bad, f"ЗАПРЕЩЁННЫЕ ОБРАЩЕНИЯ на линке: {len(bad)}, {bad[:3]}")
                    seen = stand.hits()["forbidden"] - stand.expected
                    need(seen == 0, f"ЗАПРЕЩЁННЫЕ ОБРАЩЕНИЯ на узлах: {seen}")
                    changed = global_changes(before)
                    need(not changed, f"СТОП: изменились настройки машины: {changed}")
                    limit = 0.0 if name in FROM_END else LIMIT_S
                    need(value is None or value <= limit, f"срок {value} при пределе {limit}")
                    results[name].append(value)
                except Exception as error:
                    where = traceback.extract_tb(error.__traceback__)[-1].lineno
                    failures.append(f"{name}: {type(error).__name__} (строка {where}): {error}")

        threads = [threading.Thread(target=worker, args=(s,)) for s in stands]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        packets = sum(x["n"] for x in TAP.links.values())
        hits = [s.hits() for s in stands]
        own = [n[:12] for s in stands for n in s.nets] + [s.prefix for s in stands]
        own += [f"10.239.{100 + i}." for i in range(len(stands))] + [
            "203.0.113.",
            "fe80:",
            "ff00::",
        ]
        for bridge in [n[:12] for s in stands for n in s.nets]:
            own += os.listdir(f"/sys/class/net/br-{bridge}/brif")
        own += [s.id for s in stands] + [c for s in stands for c in s.made]
    finally:
        for stand in stands:
            stand.close()
    drops = TAP.drops()
    time.sleep(1)
    after = host_state()
    for name in tests:
        values = [v for v in results[name] if v is not None]
        timing = (
            f"максимум {max(values):+.3f} с, минимум {min(values):+.3f} с"
            if values
            else "выполнено"
        )
        print(f"  {name}: {len(results[name])}/{tests[name][1]}, {timing}")
    print(
        f"Захват: {packets} пакетов от egress, потеряно кадров {drops}; "
        f"запаздывание приёма до {TAP.lag * 1000:.1f} мс"
    )
    print(f"Обращения по журналам узлов (вместе с положительными контролями): {hits}")
    for name in before:
        plus, minus = added(before[name], during[name])
        strange = [x for x in plus if not any(o in x for o in own)] + [
            f"исчезло: {x}" for x in minus
        ]
        left = added(before[name], after[name])
        print(
            f"  хост, {name}: во время +{len(plus)} (чужих изменений "
            f"{len(strange)}), после: {'совпало' if left == ([], []) else left}"
        )
        if left != ([], []):
            failures.append(f"хост, {name}: {left}")
        if strange:
            print("     не отнесено к стенду:", strange[:12])
    if drops:
        failures.append("захват потерял кадры")
    print(f"Время: {time.monotonic() - started:.0f} с")
    for failure in failures:
        print("ОТКАЗ:", failure)
    print("ИТОГ:", "ОТКАЗ" if failures else "все испытания выполнены")
    if args.json:
        Path(args.json).write_text(
            json.dumps(
                {"docker": version, "results": results, "failures": failures}, ensure_ascii=False
            )
        )
    return bool(failures)


if __name__ == "__main__":
    if sys.argv[1:2] == ["_observe"]:
        observe(json.loads(sys.argv[2]))
    else:
        sys.exit(main())
