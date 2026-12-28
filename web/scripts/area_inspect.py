"""Структурная проверка области оценки и отпечаток фактического развёртывания.

T-024; архитектура v0.2.0 §6.2–6.3; T-028 §28.7.1, §28.7.6 (topology A). Читает состояние Docker
(`docker network inspect`, `docker inspect`, `ip addr`) и доверенную конфигурацию области из Git
(`docker compose -f web/areas/<область>.yaml config`, без переопределений) и проверяет:
- три сети области (`zap-net`, `stand-net`, `ctl-net`): bridge, Internal, gateway_mode_ipv4/ipv6 =
  isolated, IPv6 выключен, подсеть = подсети конфигурации (частная /28); у мостов на хосте нет
  адресов, кроме IPv6 link-local (см. ниже);
- участники: ровно четыре контейнера проекта с ролями stand, executor, zap, gate; все запущены;
  членство в сетях — точно по §28.7.1 (`zap-net` = {executor, zap, gate}, `stand-net` = {gate,
  stand}, `ctl-net` = {executor, gate}; executor вне `stand-net` — AG-06), посторонних контейнеров
  в сетях нет; фактический адрес в каждой сети = `ipv4_address` конфигурации (AG-01);
  `mac_address` в конфигурации запрещён (E25); портов на хосте нет; не privileged, корневая ФС
  только для чтения, cap_drop ALL, no-new-privileges, без Docker socket и сети хоста;
- web-zap (T-028 §2, §19.1): образ nulltrace-zap:v02dev; участники не перезапускались
  (RestartCount = 0); web-zap и gate запущены строго после executor (State.StartedAt) — иначе
  трафик прежнего экземпляра исполнителя не исключён и подтверждение не выдаётся;
- gate (§28.7.6): образ nulltrace-gate:v02dev; `GATE_TARGET` = фактический адрес стенда в
  `stand-net` : порт манифеста; `GATE_PROXY_LISTEN` = адрес gate в `zap-net`:3128,
  `GATE_CTL_LISTEN` = адрес gate в `ctl-net`:3129.

Отпечаток развёртывания (для area_attestation) — идентификатор, время создания и параметры каждой
сети; адреса мостов на хосте; для каждого участника — роль, идентификатор контейнера,
идентификатор образа, время старта, параметры каждого сетевого подключения (EndpointID, MAC, IP,
псевдонимы и др.) и значимые для изоляции параметры HostConfig и монтирования; плюс digest
манифеста стенда.

verify — проверка ТЕКУЩЕГО состояния, а не доказательство непрерывной изоляции: совпадение
отпечатка, отсутствие структурных нарушений, срок, целостность файла и отсутствие событий Docker
участников и сети после начала проверки (журнал событий демона ограничен и теряется при его
перезапуске). Живые проверки маршрута и IPv6 внутри участников выполняет area-check.sh verify.

    python3 area_inspect.py inspect PROJECT AREA MANIFEST_DIGEST
        JSON; код 0 — без нарушений, 1 — нарушения, 2 — область не найдена / Docker недоступен
    python3 area_inspect.py attest PROJECT AREA MD ФАЙЛ СРОК_С СВОДКА ОТПЕЧАТОК НАЧАЛО BOOT
        записать подтверждение (только если отпечаток не изменился с начала проверки и BOOT —
        `boot` gate из `/v1/state` — равен `boot` из журнала контейнера gate, AG-04)
    python3 area_inspect.py gate-boot PROJECT AREA
        `boot` из последней строки `{"ev": "ready", "boot": …}` журнала контейнера gate; код 1 — нет
    python3 area_inspect.py listeners MODE CTL_IP PROXY_IP  < снимок /proc/net/tcp{,6} gate
        MODE: DRAINING, OPEN или IDLE (GATE-I03: как DRAINING и без TCP-соединений)
    python3 area_inspect.py idle-state BOOT  < /v1/state gate (GATE-I03: неактивный gate)
    python3 area_inspect.py verify PROJECT AREA MANIFEST_DIGEST ФАЙЛ
        VALID | INVALID (недействительное подтверждение удаляется); код 0 | 1
"""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
from typing import Any

ROLES = ("stand", "executor", "zap", "gate")
# Членство в сетях — точно (§28.7.1): роль → её сети.
NETWORKS: dict[str, frozenset[str]] = {
    "zap-net": frozenset({"executor", "zap", "gate"}),
    "stand-net": frozenset({"gate", "stand"}),
    "ctl-net": frozenset({"executor", "gate"}),
}
ROLE_NETWORKS = {r: frozenset(n for n, rs in NETWORKS.items() if r in rs) for r in ROLES}
CHECK_VERSION = "area-check/2"
ZAP_IMAGE = "nulltrace-zap:v02dev"
GATE_IMAGE = "nulltrace-gate:v02dev"
GATE_PROXY_PORT = 3128
GATE_CTL_PORT = 3129
STARTED_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z")


class UnavailableError(Exception):
    pass


def docker_json(*args: str) -> Any:
    try:
        out = subprocess.run(
            ["docker", *args], check=True, capture_output=True, text=True, timeout=30
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise UnavailableError(" ".join(args[:2])) from exc
    return json.loads(out)


def docker_lines(*args: str) -> list[str]:
    try:
        out = subprocess.run(
            ["docker", *args], check=True, capture_output=True, text=True, timeout=30
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise UnavailableError(" ".join(args[:2])) from exc
    return [line for line in out.splitlines() if line.strip()]


def bridge_addresses(bridge: str) -> list[str] | None:
    try:
        out = subprocess.run(
            ["ip", "-o", "addr", "show", "dev", bridge],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return [line.split()[3] for line in out.splitlines() if len(line.split()) > 3]


ENDPOINT_KEYS = (
    "NetworkID",
    "EndpointID",
    "MacAddress",
    "IPAddress",
    "IPPrefixLen",
    "Gateway",
    "GlobalIPv6Address",
    "GlobalIPv6PrefixLen",
    "IPv6Gateway",
    "Aliases",
    "DNSNames",
    "Links",
    "DriverOpts",
)
HOST_CONFIG_KEYS = (
    "NetworkMode",
    "Privileged",
    "ReadonlyRootfs",
    "CapAdd",
    "CapDrop",
    "SecurityOpt",
    "PortBindings",
    "PublishAllPorts",
    "Sysctls",
    "Dns",
    "ExtraHosts",
    "PidMode",
    "IpcMode",
    "Devices",
)


def endpoints_of(ns: dict[str, Any]) -> dict[str, Any]:
    """Сетевые подключения участника: каждое отключение/подключение меняет EndpointID."""
    out: dict[str, Any] = {}
    for name, ep in sorted((ns.get("Networks") or {}).items()):
        ep = ep or {}
        item = {k: ep.get(k) for k in ENDPOINT_KEYS}
        for k in ("Aliases", "DNSNames", "Links"):
            item[k] = sorted(item[k] or [])
        out[name] = item
    return out


def host_config_of(c: dict[str, Any]) -> dict[str, Any]:
    hc = c.get("HostConfig") or {}
    item = {k: hc.get(k) for k in HOST_CONFIG_KEYS}
    item["Mounts"] = sorted(
        (m.get("Type"), m.get("Source"), m.get("Destination"), bool(m.get("RW")))
        for m in c.get("Mounts") or []
    )
    return item


# REQ-116 (архитектура §6.6): (NanoCpus, Memory, PidsLimit) участников — как в web/areas/*.yaml.
MIB = 1024 * 1024
_SMALL = (500_000_000, 128 * MIB, 64)
ROLE_LIMITS = {
    "stand": _SMALL,
    "executor": _SMALL,
    "zap": (2_000_000_000, 2048 * MIB, 256),
    "gate": _SMALL,
}

# Обязательные tmpfs и их размер (байты): состав точный, лишний или отсутствующий — нарушение.
_TMP = {"/tmp": 8 * MIB}  # noqa: S108 — путь tmpfs контейнера
ROLE_TMPFS = {
    "stand": _TMP,
    "executor": _TMP,
    "zap": {"/home/zap": 256 * MIB, "/tmp": 64 * MIB},  # noqa: S108
    "gate": _TMP,
}
ZAP_HEAP = "1024m"  # -Xmx web-zap (lab/zap/start-zap.sh)
SIZE_RE = re.compile(r"([1-9][0-9]*)([kmg]?)", re.IGNORECASE)


def tmpfs_size(opts: Any) -> int | None:
    """`size=` параметров tmpfs в байтах; нет, задан не один раз или иной формат — None."""
    values = [o[5:] for o in str(opts or "").split(",") if o.startswith("size=")]
    m = SIZE_RE.fullmatch(values[0]) if len(values) == 1 else None
    return int(m[1]) * 1024 ** " kmg".index(m[2].lower() or " ") if m else None


def limit_problems(role: str, hc: dict[str, Any]) -> list[str]:
    """REQ-116: фактические лимиты контейнера, состав и размер tmpfs."""
    out: list[str] = []
    actual = (hc.get("NanoCpus"), hc.get("Memory"), hc.get("PidsLimit"))
    if actual != ROLE_LIMITS[role]:
        out.append(f"участник {role}: лимиты CPU/памяти/PID {actual} вместо {ROLE_LIMITS[role]}")
    tmpfs, want = hc.get("Tmpfs") or {}, ROLE_TMPFS[role]
    for path in sorted(want.keys() - tmpfs.keys()):
        out.append(f"участник {role}: нет обязательного tmpfs {path}")
    for path in sorted(tmpfs.keys() - want.keys()):
        out.append(f"участник {role}: лишний tmpfs {path}")
    for path in sorted(want.keys() & tmpfs.keys()):
        size = tmpfs_size(tmpfs[path])
        if size != want[path]:
            out.append(f"участник {role}: размер tmpfs {path} {size} вместо {want[path]}")
    return out


def heap_problems(env: dict[str, str]) -> list[str]:
    """REQ-116: предел heap web-zap. `_JAVA_OPTIONS` JVM применяет после аргументов: он отменил
    бы `-Xmx`, поэтому запрещён."""
    out: list[str] = []
    if env.get("ZAP_HEAP") != ZAP_HEAP:
        out.append(f"участник zap: ZAP_HEAP не равен {ZAP_HEAP}")
    if "_JAVA_OPTIONS" in env:
        out.append("участник zap: задан _JAVA_OPTIONS (может отменить предел heap)")
    return out


def started_ns(value: Any) -> int | None:
    """`State.StartedAt` (RFC 3339 UTC, дробная часть до 9 цифр без хвостовых нулей) → нс эпохи.

    Строки сравнивать нельзя: `…:05.1Z` > `…:05.12Z` лексикографически. Иной формат — None.
    """
    m = STARTED_RE.fullmatch(value) if isinstance(value, str) else None
    if m is None:
        return None
    base = datetime.datetime.fromisoformat(m[1]).replace(tzinfo=datetime.UTC)
    return int(base.timestamp()) * 10**9 + int((m[2] or "").ljust(9, "0"))


def zap_problems(by_role: dict[str, list[dict[str, Any]]]) -> list[str]:
    """T-028 §19.1: образ web-zap, отсутствие перезапусков, web-zap запущен после executor."""
    out: list[str] = []
    for role in ROLES:
        for c in by_role.get(role, []):
            if (n := c.get("RestartCount")) != 0:
                out.append(f"участник {role}: перезапускался (RestartCount {n})")
    for role, image in (("zap", ZAP_IMAGE), ("gate", GATE_IMAGE)):
        for c in by_role.get(role, []):
            if (c.get("Config") or {}).get("Image") != image:
                out.append(f"участник {role}: образ не {image}")
    for role in ("zap", "gate"):
        if len(by_role.get(role, [])) != 1 or len(by_role.get("executor", [])) != 1:
            continue
        t = started_ns((by_role[role][0].get("State") or {}).get("StartedAt"))
        ex = started_ns((by_role["executor"][0].get("State") or {}).get("StartedAt"))
        if t is None or ex is None:
            out.append(f"участники {role}/executor: время запуска не определено")
        elif t <= ex:
            out.append(f"участник {role}: запущен не после executor (T-028 §19.1) — нужны down/up")
    return out


def env_of(c: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in (c.get("Config") or {}).get("Env") or []:
        key, sep, value = str(item).partition("=")
        if sep:
            out[key] = value
    return out


def gate_problems(
    gate_env: dict[str, str],
    ips: dict[str, dict[str, str]],
    stand_port: Any,
    auth_actions: str | None = None,
) -> list[str]:
    """AG-01: цель и адреса gate — только из доверенной конфигурации, точное совпадение строк."""
    out: list[str] = []
    stand = ips.get("stand", {}).get("stand-net")
    gate = ips.get("gate", {})
    if (
        type(stand_port) is not int
        or not stand
        or not gate.get("zap-net")
        or not gate.get("ctl-net")
    ):
        return ["участник gate: адреса или порт стенда не определены"]
    if gate_env.get("GATE_TARGET") != f"{stand}:{stand_port}":
        out.append(
            "участник gate: GATE_TARGET не равен адресу стенда в stand-net и порту манифеста"
        )
    if gate_env.get("GATE_PROXY_LISTEN") != f"{gate['zap-net']}:{GATE_PROXY_PORT}":
        out.append(
            f"участник gate: GATE_PROXY_LISTEN не равен адресу gate в zap-net:{GATE_PROXY_PORT}"
        )
    if gate_env.get("GATE_CTL_LISTEN") != f"{gate['ctl-net']}:{GATE_CTL_PORT}":
        out.append(f"участник gate: GATE_CTL_LISTEN не равен адресу gate в ctl-net:{GATE_CTL_PORT}")
    if gate_env.get("GATE_AUTH_ACTIONS") != auth_actions or auth_actions == "":
        out.append("участник gate: GATE_AUTH_ACTIONS не равен действиям сессии манифеста (T-030)")
    return out


def manifest_auth_actions(area: str) -> str | None:
    """T-030 §2: ожидаемое `GATE_AUTH_ACTIONS` по манифесту; без `auth` — переменной нет. Манифест
    не разобран — пустая строка: не совпадает ни с чем, область не подтверждается."""
    path = os.environ.get("MANIFEST_OVERRIDE") or f"web/stands/{area}/manifest.json"
    try:
        with open(path, encoding="utf-8") as fh:
            auth = json.load(fh)["auth"]
        return (
            None
            if auth is None
            else f"login={auth['login']['path']} logout={auth['logout']['path']}"
        )
    except (OSError, ValueError, KeyError, TypeError):
        return ""


def trusted_config(area: str) -> dict[str, Any]:
    """Доверенная конфигурация области — файл в Git без переопределений (AG-01)."""
    env = dict(os.environ)
    env.setdefault("NT_ATTEST_DIR", "/nonexistent")  # только для подстановки в config
    try:
        out = subprocess.run(
            ["docker", "compose", "-f", f"web/areas/{area}.yaml", "config", "--format", "json"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        ).stdout
        doc = json.loads(out)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise UnavailableError("конфигурация области") from exc
    if not isinstance(doc, dict):
        raise UnavailableError("конфигурация области")
    return doc


def config_problems(
    cfg: dict[str, Any],
) -> tuple[list[str], dict[str, str], dict[str, dict[str, str]]]:
    """Подсети и адреса из конфигурации: (нарушения, сеть → подсеть, роль → {сеть → адрес}).

    Каждая сеть — частная /28 из `ipam.config`; каждый участник имеет `ipv4_address` в каждой своей
    сети; `mac_address` (у службы или подключения) запрещён (E25: совпадение MAC подделывается при
    создании)."""
    out: list[str] = []
    subnets: dict[str, str] = {}
    for net in NETWORKS:
        conf = ((cfg.get("networks") or {}).get(net) or {}).get("ipam") or {}
        items = conf.get("config") or []
        subnet = items[0].get("subnet") if len(items) == 1 and isinstance(items[0], dict) else None
        try:
            parsed = ipaddress.IPv4Network(subnet) if isinstance(subnet, str) else None
        except ValueError:
            parsed = None
        if (
            parsed is None
            or parsed.prefixlen != 28
            or not parsed.is_private
            or str(parsed) != subnet
        ):
            out.append(f"конфигурация: сеть {net} — нет частной подсети /28")
            continue
        subnets[net] = subnet
    addresses: dict[str, dict[str, str]] = {}
    for name, svc in (cfg.get("services") or {}).items():
        role = ((svc or {}).get("labels") or {}).get("org.nulltrace.area.role")
        if role not in ROLES:
            continue
        if "mac_address" in svc:
            out.append(f"конфигурация: служба {name} задаёт mac_address")
        nets = svc.get("networks") or {}
        item: dict[str, str] = {}
        for net in ROLE_NETWORKS[role]:
            ep = nets.get(net) if isinstance(nets, dict) else None
            ip = (ep or {}).get("ipv4_address")
            if not isinstance(ip, str):
                out.append(f"конфигурация: участник {role} без ipv4_address в {net}")
                continue
            if net in subnets and ipaddress.IPv4Address(ip) not in ipaddress.IPv4Network(
                subnets[net]
            ):
                out.append(f"конфигурация: адрес участника {role} вне подсети {net}")
            item[net] = ip
        for net, ep in nets.items() if isinstance(nets, dict) else []:
            if isinstance(ep, dict) and "mac_address" in ep:
                out.append(f"конфигурация: служба {name} задаёт mac_address в {net}")
        addresses[role] = item
    for role in ROLES:
        if role not in addresses:
            out.append(f"конфигурация: нет участника {role}")
    return out, subnets, addresses


def manifest_port(area: str) -> Any:
    path = os.environ.get("MANIFEST_OVERRIDE") or f"web/stands/{area}/manifest.json"
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)["origin"]["port"]
    except (OSError, ValueError, KeyError, TypeError):
        return None


def network_problems(net: dict[str, Any], key: str, area: str, subnet: str | None) -> list[str]:
    out: list[str] = []
    opts = net.get("Options") or {}
    if net.get("Driver") != "bridge":
        out.append(f"сеть {key}: драйвер не bridge")
    if net.get("Internal") is not True:
        out.append(f"сеть {key}: не internal")
    for family in ("ipv4", "ipv6"):
        if opts.get(f"com.docker.network.bridge.gateway_mode_{family}") != "isolated":
            out.append(f"сеть {key}: gateway_mode_{family} не isolated")
    if net.get("EnableIPv6"):
        out.append(f"сеть {key}: IPv6 включён")
    if (net.get("Labels") or {}).get("org.nulltrace.area") != area:
        out.append(f"сеть {key}: метка области не совпадает")
    actual = [c.get("Subnet") for c in ((net.get("IPAM") or {}).get("Config") or [])]
    if subnet is None or actual != [subnet]:
        out.append(f"сеть {key}: подсеть не равна подсети конфигурации")
    return out


def inspect(project: str, area: str, manifest_digest: str) -> dict[str, Any]:
    problems: list[str] = []
    nets_by_key: dict[str, dict[str, Any]] = {}
    for net_id in docker_lines(
        "network",
        "ls",
        "-q",
        "--no-trunc",
        "--filter",
        f"label=com.docker.compose.project={project}",
    ):
        net = docker_json("network", "inspect", net_id)[0]
        key = (net.get("Labels") or {}).get("com.docker.compose.network")
        if key in nets_by_key or key not in NETWORKS:
            problems.append(f"сеть проекта вне конфигурации: {key}")
            continue
        nets_by_key[key] = net
    if not nets_by_key:
        raise UnavailableError("сети области не найдены")
    cfg_problems, subnets, expected = config_problems(trusted_config(area))
    problems.extend(cfg_problems)
    bridges: dict[str, dict[str, Any]] = {}
    for key in NETWORKS:
        net = nets_by_key.get(key)
        if net is None:
            problems.append(f"сеть {key}: не найдена")
            continue
        problems.extend(network_problems(net, key, area, subnets.get(key)))
        opts = net.get("Options") or {}
        bridge = opts.get("com.docker.network.bridge.name") or f"br-{net['Id'][:12]}"
        addrs = bridge_addresses(bridge)
        if addrs is None:
            problems.append(f"мост {key}: интерфейс на хосте не найден")
        else:
            # IPv6 link-local (fe80::/10) ядро назначает мосту автоматически при подключении
            # участников; он допустим только потому, что у участников IPv6 выключен (проверяется
            # изнутри каждого участника в area-check.sh).
            routable = [a for a in addrs if not a.lower().startswith("fe80:")]
            if routable:
                problems.append(f"мост {key}: у интерфейса на хосте есть адреса ({len(routable)})")
        bridges[key] = {"name": bridge, "addresses": sorted(addrs or [])}

    ids = docker_lines(
        "ps", "-aq", "--no-trunc", "--filter", f"label=com.docker.compose.project={project}"
    )
    containers = docker_json("inspect", *ids) if ids else []
    by_role: dict[str, list[dict[str, Any]]] = {r: [] for r in ROLES}
    for c in containers:
        labels = c["Config"].get("Labels") or {}
        role = labels.get("org.nulltrace.area.role")
        if labels.get("org.nulltrace.area") != area or role not in ROLES:
            problems.append("участник: контейнер проекта без роли области")
            continue
        by_role[role].append(c)
    for role in ROLES:
        if len(by_role[role]) != 1:
            problems.append(f"участник {role}: ожидается ровно один контейнер")
    role_of = {c["Id"]: r for r, cs in by_role.items() for c in cs}
    name_of = {net["Name"]: key for key, net in nets_by_key.items()}
    for key, net in nets_by_key.items():
        attached = set((net.get("Containers") or {}).keys())
        strangers = attached - set(role_of)
        if strangers:
            problems.append(f"сеть {key}: посторонние контейнеры ({len(strangers)})")
        if {role_of[i] for i in attached if i in role_of} != NETWORKS[key] or len(attached) != len(
            NETWORKS[key]
        ):
            problems.append(f"сеть {key}: состав участников не равен {sorted(NETWORKS[key])}")

    participants: list[dict[str, Any]] = []
    ips: dict[str, dict[str, str]] = {}
    for role in ROLES:
        for c in by_role[role]:
            hc, ns = c["HostConfig"], c["NetworkSettings"]
            if not c["State"].get("Running"):
                problems.append(f"участник {role}: не запущен")
            joined = {name_of.get(n, n) for n in (ns.get("Networks") or {})}
            if joined != ROLE_NETWORKS[role]:
                problems.append(
                    f"участник {role}: сети {sorted(joined)} вместо {sorted(ROLE_NETWORKS[role])}"
                )
            if hc.get("NetworkMode") in ("host", "bridge", "default"):
                problems.append(f"участник {role}: сетевой режим {hc.get('NetworkMode')}")
            if hc.get("PortBindings") or any(v for v in (ns.get("Ports") or {}).values()):
                problems.append(f"участник {role}: опубликованы порты на хосте")
            if hc.get("Privileged"):
                problems.append(f"участник {role}: privileged")
            if not hc.get("ReadonlyRootfs"):
                problems.append(f"участник {role}: корневая ФС не только для чтения")
            if "ALL" not in (hc.get("CapDrop") or []) or hc.get("CapAdd"):
                problems.append(f"участник {role}: capabilities не сброшены")
            if not any(o.startswith("no-new-privileges") for o in hc.get("SecurityOpt") or []):
                problems.append(f"участник {role}: нет no-new-privileges")
            if any("docker.sock" in (m.get("Source") or "") for m in c.get("Mounts") or []):
                problems.append(f"участник {role}: смонтирован Docker socket")
            problems.extend(limit_problems(role, hc))
            if role == "zap":
                problems.extend(heap_problems(env_of(c)))
            item = {
                name_of[n]: (ep or {}).get("IPAddress") or ""
                for n, ep in (ns.get("Networks") or {}).items()
                if n in name_of
            }
            for net_key, ip in item.items():
                if ip != expected.get(role, {}).get(net_key):
                    problems.append(f"участник {role}: адрес в {net_key} не равен ipv4_address")
            ips[role] = item
            participants.append(
                {
                    "role": role,
                    "name": c["Name"].lstrip("/"),
                    "ips": dict(sorted(item.items())),
                    "container_id": c["Id"],
                    "image_id": c["Image"],
                    "started_at": c["State"].get("StartedAt"),
                    "endpoints": endpoints_of(ns),
                    "host_config": host_config_of(c),
                }
            )

    problems.extend(zap_problems(by_role))
    if len(by_role["gate"]) == 1:
        problems.extend(
            gate_problems(
                env_of(by_role["gate"][0]), ips, manifest_port(area), manifest_auth_actions(area)
            )
        )
    participants.sort(key=lambda p: p["role"])
    fingerprint = {
        "check_version": CHECK_VERSION,
        "project": project,
        "area": area,
        "manifest_digest": manifest_digest,
        "networks": {
            key: {
                "id": net["Id"],
                "created": net.get("Created"),
                "internal": net.get("Internal"),
                "enable_ipv6": net.get("EnableIPv6"),
                "options": dict(sorted((net.get("Options") or {}).items())),
                "ipam": (net.get("IPAM") or {}).get("Config"),
            }
            for key, net in sorted(nets_by_key.items())
        },
        "bridges": dict(sorted(bridges.items())),
        "participants": [
            {
                k: p[k]
                for k in (
                    "role",
                    "container_id",
                    "image_id",
                    "started_at",
                    "endpoints",
                    "host_config",
                )
            }
            for p in participants
        ],
    }
    canon = json.dumps(fingerprint, sort_keys=True, separators=(",", ":")).encode()
    return {
        "problems": problems,
        "bridges": {k: v["name"] for k, v in sorted(bridges.items())},
        "participants": participants,
        "fingerprint": fingerprint,
        "fingerprint_digest": "sha256:" + hashlib.sha256(canon).hexdigest(),
    }


DOCKER_DNS = "127.0.0.11"  # встроенный DNS Docker: единственное точное исключение (§28.7.6)


def _hex_endpoint(text: str) -> tuple[str, int]:
    addr, port = text.split(":")
    if len(addr) != 8:
        raise ValueError("address")
    ip = ".".join(str(int(addr[i : i + 2], 16)) for i in (6, 4, 2, 0))
    return ip, int(port, 16)


# GATE-I03: в неактивной области у gate нет TCP-соединений. Допустимы только слушатели и TIME_WAIT
# (06: сокета и процесса нет, данных не несёт — след закрытых им вызовов управления).
TCP_LISTEN, TCP_TIME_WAIT = "0A", "06"


def listener_problems(dump: str, mode: str, ctl: str, proxy: str) -> list[str]:
    """Слушающие TCP-сокеты gate по снимку `/proc/net/tcp` и `/proc/net/tcp6` (строки `== файл`).

    DRAINING: ровно `ctl`:3129 и не более одного сокета Docker DNS (`127.0.0.11`, любой порт);
    OPEN: дополнительно ровно `proxy`:3128. В `tcp6` слушающих сокетов нет. IDLE (GATE-I03,
    `verify` неактивной области) — слушатели как DRAINING и, кроме того, ни одного TCP-соединения
    (любое состояние, кроме LISTEN и TIME_WAIT, в `tcp` и `tcp6`). Снимок не разобран — проблема
    (fail-closed)."""
    idle = mode == "IDLE"
    if idle:
        mode = "DRAINING"
    if mode not in ("DRAINING", "OPEN"):
        return [f"режим {mode}"]
    files: dict[str, list[str]] = {}
    current = None
    for line in dump.splitlines():
        if line.startswith("== "):
            current = line[3:].strip()
            files[current] = []
        elif current is not None and line.strip():
            files[current].append(line)
    if set(files) != {"net/tcp", "net/tcp6"}:
        return ["снимок /proc/net/tcp не получен"]
    found: list[tuple[str, int]] = []
    connections: list[str] = []
    try:
        for name, rows in files.items():
            if not rows or rows[0].split()[:2] != ["sl", "local_address"]:
                return [f"{name}: формат"]
            for row in rows[1:]:
                cols = row.split()
                if not re.fullmatch(r"[0-9A-F]{2}", cols[3]):
                    raise ValueError(cols[3])
                if cols[3] != TCP_LISTEN:
                    if cols[3] != TCP_TIME_WAIT:
                        if name == "net/tcp6":
                            connections.append(f"tcp6 состояние {cols[3]}")
                        else:
                            (lip, lport), (rip, rport) = (
                                _hex_endpoint(cols[1]),
                                _hex_endpoint(cols[2]),
                            )
                            connections.append(f"{lip}:{lport}→{rip}:{rport} состояние {cols[3]}")
                    continue
                if name == "net/tcp6":
                    return ["слушающий сокет IPv6"]
                found.append(_hex_endpoint(cols[1]))
    except (IndexError, ValueError):
        return ["снимок /proc/net/tcp не разобран"]
    dns = [f for f in found if f[0] == DOCKER_DNS]
    rest = sorted(f for f in found if f[0] != DOCKER_DNS)
    want = sorted([(ctl, GATE_CTL_PORT)] + ([(proxy, GATE_PROXY_PORT)] if mode == "OPEN" else []))
    problems = []
    if len(dns) > 1:
        problems.append(f"сокетов {DOCKER_DNS}: {len(dns)}")
    if rest != want:
        got = ", ".join(f"{ip}:{port}" for ip, port in rest) or "нет"
        problems.append(f"слушающие сокеты ({mode}): {got}")
    if idle and connections:
        problems.append("TCP-соединения gate в неактивной области: " + ", ".join(connections))
    return problems


def idle_state_problems(doc: object, boot: str) -> list[str]:
    """GATE-I03: состояние неактивного gate по `/v1/state` (сверяется вместе со снимком `/proc`,
    независимым от gate): та же загрузка, прогона нет или CLOSED, DRAINING, слушатель прокси
    закрыт, нет допущенных операций, открытых разрешений, обработчиков прокси, сокетов к стенду и
    от web-zap, `quiesced = true`. Нет поля или иной тип — проблема (fail-closed)."""
    if not isinstance(doc, dict):
        return ["состояние gate не получено"]
    want: dict[str, object] = {
        "boot": boot,
        "proxy_mode": "DRAINING",
        "proxy_listening": 0,
        "active": 0,
        "permits_open": 0,
        "proxy_handlers": 0,
        "upstream_sockets": 0,
        "downstream_sockets": 0,
        "quiesced": True,
    }
    problems = [
        f"gate {k}={doc.get(k)!r} (нужно {v!r})"
        for k, v in want.items()
        if k not in doc or type(doc[k]) is not type(v) or doc[k] != v
    ]
    if "run_id" not in doc:
        problems.append("gate run_id отсутствует")
    if "run_state" not in doc or doc["run_state"] not in (None, "CLOSED"):
        problems.append(f"gate run_state={doc.get('run_state')!r} (нужно None или 'CLOSED')")
    return problems


BOOT_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def gate_boot_from_logs(container_id: str) -> str | None:
    """AG-04, путь 1 (хост): `boot` из последней строки `{"ev":"ready"}` журнала контейнера gate
    (gate печатает её один раз при каждом запуске; после `docker start` того же контейнера прежние
    строки остаются в журнале — первая строка была бы прежним boot); иначе None."""
    try:
        proc = subprocess.run(
            ["docker", "logs", container_id],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return boot_from_log(proc.stdout)


def boot_from_log(text: str) -> str | None:
    boot: str | None = None
    for line in text.splitlines():
        if not line.startswith("{"):
            continue
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if isinstance(doc, dict) and doc.get("ev") == "ready":
            value = doc.get("boot")
            boot = value if isinstance(value, str) and BOOT_RE.fullmatch(value) else None
    return boot


def gate_container(result: dict[str, Any]) -> str | None:
    found = [p["container_id"] for p in result["participants"] if p["role"] == "gate"]
    return found[0] if len(found) == 1 else None


def attest(
    project: str,
    area: str,
    manifest_digest: str,
    out: str,
    max_age_s: int,
    summary: str,
    expected: str,
    events_since: str,
    boot: str,
) -> int:
    """Записать area_attestation.

    Только если структурная проверка без нарушений и развёртывание не изменилось с начала проверки
    (`expected` — отпечаток, при котором выполнялись сетевые проверки).
    """
    result = inspect(project, area, manifest_digest)
    if result["problems"] or result["fingerprint_digest"] != expected:
        return 1
    gate = gate_container(result)
    if gate is None or BOOT_RE.fullmatch(boot) is None or gate_boot_from_logs(gate) != boot:
        return 1  # AG-04: boot по двум независимым путям не совпал
    now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    doc = {
        "schema": "area-attestation/1",
        "area": area,
        "project": project,
        "manifest_digest": manifest_digest,
        "check_version": CHECK_VERSION,
        "checked_at": now.isoformat(),
        "expires_at": (now + datetime.timedelta(seconds=max_age_s)).isoformat(),
        "network_checks": summary,
        "fingerprint": result["fingerprint"],
        "fingerprint_digest": result["fingerprint_digest"],
        "events_since": float(events_since),
        "gate_boot": boot,
    }
    doc["attestation_digest"] = self_digest(doc)
    tmp = f"{out}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2, sort_keys=True)
    os.chmod(tmp, 0o444)
    os.replace(tmp, out)
    print(result["fingerprint_digest"])
    return 0


def self_digest(doc: dict[str, Any]) -> str:
    """Контроль целостности файла: обнаруживает повреждение и правку, но не подделку (см. T-024)."""
    body = {k: v for k, v in doc.items() if k != "attestation_digest"}
    canon = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return "sha256:" + hashlib.sha256(canon).hexdigest()


# События Docker, не меняющие состояние участника: собственные проверки (exec), healthcheck, чтение.
IGNORED_ACTIONS = ("exec_create", "exec_start", "exec_die", "health_status", "top", "archive-path")


def event_change(ev: dict[str, Any], net_ids: set[str], ids: set[str]) -> str | None:
    """Событие Docker, меняющее участника или сеть области; None — постороннее или чтение."""
    actor = ev.get("Actor") or {}
    action = str(ev.get("Action") or ev.get("status") or "")
    if action.startswith(IGNORED_ACTIONS):
        return None
    attrs = actor.get("Attributes") or {}
    if ev.get("Type") == "container" and actor.get("ID") in ids:
        return f"container {action.split(':')[0]}"
    if ev.get("Type") == "network" and (
        actor.get("ID") in net_ids or attrs.get("container") in ids
    ):
        return f"network {action}"
    return None


def events_after(since: float, net_ids: set[str], ids: set[str]) -> list[str]:
    """События участников и сети области после начала проверки (в т. ч. ослабление с возвратом).

    Журнал событий Docker хранится в памяти демона ограниченно и теряется при его перезапуске:
    отсутствие событий — не доказательство непрерывной изоляции.
    """
    try:
        out = subprocess.run(
            [
                "docker",
                "events",
                "--format",
                "{{json .}}",
                "--since",
                f"{since:.6f}",
                "--until",
                f"{datetime.datetime.now(datetime.UTC).timestamp():.6f}",
                "--filter",
                "type=container",
                "--filter",
                "type=network",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        ).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise UnavailableError("docker events") from exc
    found: list[str] = []
    for line in out.splitlines():
        try:
            ev = json.loads(line)
        except ValueError as exc:
            raise UnavailableError("docker events: формат") from exc
        change = event_change(ev, net_ids, ids)
        if change is not None:
            found.append(change)
    return found


def verify(project: str, area: str, manifest_digest: str, path: str) -> int:
    """Подтверждение действительно, только если развёртывание не изменилось и срок не истёк.

    Иначе файл подтверждения удаляется (аннулирование), код 1 и причина.
    """

    def invalid(reason: str) -> int:
        with contextlib.suppress(FileNotFoundError):
            os.remove(path)
        print(f"INVALID: {reason}")
        return 1

    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except FileNotFoundError:
        print("INVALID: подтверждения нет")
        return 1
    except (ValueError, UnicodeDecodeError):
        return invalid("файл подтверждения повреждён")
    if not isinstance(doc, dict) or doc.get("attestation_digest") != self_digest(doc):
        return invalid("файл подтверждения повреждён или изменён")
    try:
        result = inspect(project, area, manifest_digest)
    except UnavailableError:
        return invalid("состояние Docker получить невозможно")
    if result["problems"]:
        return invalid("структурные нарушения области")
    if doc.get("manifest_digest") != manifest_digest:
        return invalid("манифест стенда изменился")
    if doc.get("fingerprint_digest") != result["fingerprint_digest"]:
        return invalid("развёртывание изменилось (участники, образы, время старта или сеть)")
    gate = gate_container(result)
    if gate is None or gate_boot_from_logs(gate) != doc.get("gate_boot"):
        return invalid("boot gate изменился или не прочитан (AG-04)")
    try:
        expires = datetime.datetime.fromisoformat(doc["expires_at"])
    except (KeyError, ValueError):
        return invalid("срок действия не определён")
    if datetime.datetime.now(datetime.UTC) >= expires:
        return invalid("срок действия истёк")
    fp = result["fingerprint"]
    ids = {p["container_id"] for p in fp["participants"]}
    net_ids = {n["id"] for n in fp["networks"].values()}
    try:
        events = events_after(float(doc["events_since"]), net_ids, ids)
    except (KeyError, TypeError, ValueError):
        return invalid("время начала проверки не определено")
    except UnavailableError:
        return invalid("журнал событий Docker недоступен")
    if events:
        return invalid(
            f"после проверки были изменения участников или сети ({', '.join(events[:3])})"
        )
    print(f"VALID: {result['fingerprint_digest']}")
    return 0


def main(argv: list[str]) -> int:
    try:
        if len(argv) == 4 and argv[0] == "inspect":
            result = inspect(*argv[1:])
            print(json.dumps(result, ensure_ascii=False))
            return 1 if result["problems"] else 0
        if len(argv) == 10 and argv[0] == "attest":
            return attest(
                argv[1], argv[2], argv[3], argv[4], int(argv[5]), argv[6], argv[7], argv[8], argv[9]
            )
        if len(argv) == 3 and argv[0] == "gate-boot":
            found = [
                c
                for c in docker_lines(
                    "ps",
                    "-q",
                    "--no-trunc",
                    "--filter",
                    f"label=com.docker.compose.project={argv[1]}",
                    "--filter",
                    "label=org.nulltrace.area.role=gate",
                )
            ]
            boot = gate_boot_from_logs(found[0]) if len(found) == 1 else None
            print(boot or "")
            return 0 if boot else 1
        if len(argv) == 4 and argv[0] == "listeners":
            problems = listener_problems(sys.stdin.read(), argv[1], argv[2], argv[3])
            print("; ".join(problems) or "LISTENERS_OK")
            return 1 if problems else 0
        if len(argv) == 2 and argv[0] == "idle-state":
            try:
                doc = json.loads(sys.stdin.read())
            except ValueError:
                doc = None
            problems = idle_state_problems(doc, argv[1])
            print("; ".join(problems) or "IDLE_STATE_OK")
            return 1 if problems else 0
        if len(argv) == 5 and argv[0] == "verify":
            return verify(*argv[1:])
    except UnavailableError as exc:
        print(json.dumps({"unavailable": str(exc)}))
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
