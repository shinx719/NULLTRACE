"""Структурная проверка области оценки и отпечаток фактического развёртывания.

T-024; архитектура v0.2.0 §6.2–6.3. Читает состояние Docker (`docker network inspect`,
`docker inspect`, `ip addr`) и проверяет:
- сеть области: bridge, Internal, gateway_mode_ipv4/ipv6 = isolated, IPv6 выключен; у моста на
  хосте нет адресов, кроме IPv6 link-local (см. ниже);
- участники: ровно три контейнера проекта с ролями stand, executor, zap; все запущены; каждый
  подключён только к сети области; посторонних контейнеров в сети нет; портов на хосте нет; не
  privileged, корневая ФС только для чтения, cap_drop ALL, no-new-privileges, без Docker socket и
  сети хоста;
- web-zap (T-028 §2, §19.1): образ nulltrace-zap:v02dev; участники не перезапускались
  (RestartCount = 0); web-zap запущен строго после executor (State.StartedAt) — иначе трафик
  прокси прежнего экземпляра исполнителя не исключён и подтверждение не выдаётся.

Отпечаток развёртывания (для area_attestation) — идентификатор, время создания и параметры сети;
адреса моста на хосте; для каждого участника — роль, идентификатор контейнера, идентификатор образа,
время старта, параметры каждого сетевого подключения (EndpointID, MAC, IP, псевдонимы и др.) и
значимые для изоляции параметры HostConfig и монтирования; плюс digest манифеста стенда.

verify — проверка ТЕКУЩЕГО состояния, а не доказательство непрерывной изоляции: совпадение
отпечатка, отсутствие структурных нарушений, срок, целостность файла и отсутствие событий Docker
участников и сети после начала проверки (журнал событий демона ограничен и теряется при его
перезапуске). Живые проверки маршрута и IPv6 внутри участников выполняет area-check.sh verify.

    python3 area_inspect.py inspect PROJECT AREA MANIFEST_DIGEST
        JSON; код 0 — без нарушений, 1 — нарушения, 2 — область не найдена / Docker недоступен
    python3 area_inspect.py attest PROJECT AREA MANIFEST_DIGEST ФАЙЛ СРОК_С СВОДКА ОТПЕЧАТОК НАЧАЛО
        записать подтверждение (только если отпечаток не изменился с начала проверки)
    python3 area_inspect.py verify PROJECT AREA MANIFEST_DIGEST ФАЙЛ
        VALID | INVALID (недействительное подтверждение удаляется); код 0 | 1
"""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
from typing import Any

ROLES = ("stand", "executor", "zap")
CHECK_VERSION = "area-check/1"
ZAP_IMAGE = "nulltrace-zap:v02dev"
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
    for c in by_role.get("zap", []):
        if (c.get("Config") or {}).get("Image") != ZAP_IMAGE:
            out.append(f"участник zap: образ не {ZAP_IMAGE}")
    if len(by_role.get("zap", [])) == 1 and len(by_role.get("executor", [])) == 1:
        zap = started_ns((by_role["zap"][0].get("State") or {}).get("StartedAt"))
        ex = started_ns((by_role["executor"][0].get("State") or {}).get("StartedAt"))
        if zap is None or ex is None:
            out.append("участники zap/executor: время запуска не определено")
        elif zap <= ex:
            out.append("участник zap: запущен не после executor (T-028 §19.1) — нужны down/up")
    return out


def inspect(project: str, area: str, manifest_digest: str) -> dict[str, Any]:
    problems: list[str] = []
    nets = docker_lines(
        "network",
        "ls",
        "-q",
        "--no-trunc",
        "--filter",
        f"label=com.docker.compose.project={project}",
        "--filter",
        "label=com.docker.compose.network=area",
    )
    if len(nets) != 1:
        raise UnavailableError("сеть области не найдена")
    net = docker_json("network", "inspect", nets[0])[0]
    opts = net.get("Options") or {}
    if net.get("Driver") != "bridge":
        problems.append("сеть: драйвер не bridge")
    if net.get("Internal") is not True:
        problems.append("сеть: не internal")
    for family in ("ipv4", "ipv6"):
        if opts.get(f"com.docker.network.bridge.gateway_mode_{family}") != "isolated":
            problems.append(f"сеть: gateway_mode_{family} не isolated")
    if net.get("EnableIPv6"):
        problems.append("сеть: IPv6 включён")
    if (net.get("Labels") or {}).get("org.nulltrace.area") != area:
        problems.append("сеть: метка области не совпадает")
    bridge = opts.get("com.docker.network.bridge.name") or f"br-{net['Id'][:12]}"
    addrs = bridge_addresses(bridge)
    if addrs is None:
        problems.append("мост: интерфейс на хосте не найден")
    else:
        # IPv6 link-local (fe80::/10) ядро назначает мосту автоматически при подключении
        # участников; он допустим только потому, что у участников IPv6 выключен (проверяется
        # изнутри каждого участника в area-check.sh).
        routable = [a for a in addrs if not a.lower().startswith("fe80:")]
        if routable:
            problems.append(f"мост: у интерфейса на хосте есть адреса ({len(routable)})")

    attached = set((net.get("Containers") or {}).keys())
    ids = docker_lines(
        "ps", "-aq", "--no-trunc", "--filter", f"label=com.docker.compose.project={project}"
    )
    containers = docker_json("inspect", *ids) if ids else []
    by_role: dict[str, list[dict[str, Any]]] = {r: [] for r in ROLES}
    participants: list[dict[str, Any]] = []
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
    project_ids = {c["Id"] for c in containers}
    if attached - project_ids:
        problems.append(f"сеть: посторонние контейнеры ({len(attached - project_ids)})")
    for role in ROLES:
        for c in by_role[role]:
            hc, ns = c["HostConfig"], c["NetworkSettings"]
            if not c["State"].get("Running"):
                problems.append(f"участник {role}: не запущен")
            if c["Id"] not in attached:
                problems.append(f"участник {role}: не подключён к сети области")
            if set((ns.get("Networks") or {}).keys()) != {net["Name"]}:
                problems.append(f"участник {role}: подключён к другим сетям")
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
            ip = ((ns.get("Networks") or {}).get(net["Name"]) or {}).get("IPAddress") or ""
            participants.append(
                {
                    "role": role,
                    "name": c["Name"].lstrip("/"),
                    "ip": ip,
                    "container_id": c["Id"],
                    "image_id": c["Image"],
                    "started_at": c["State"].get("StartedAt"),
                    "endpoints": endpoints_of(ns),
                    "host_config": host_config_of(c),
                }
            )

    problems.extend(zap_problems(by_role))
    participants.sort(key=lambda p: p["role"])
    fingerprint = {
        "check_version": CHECK_VERSION,
        "project": project,
        "area": area,
        "manifest_digest": manifest_digest,
        "network": {
            "id": net["Id"],
            "created": net.get("Created"),
            "internal": net.get("Internal"),
            "enable_ipv6": net.get("EnableIPv6"),
            "options": dict(sorted(opts.items())),
        },
        "bridge": {"name": bridge, "addresses": sorted(addrs or [])},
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
        "bridge": bridge,
        "network_name": net["Name"],
        "participants": participants,
        "fingerprint": fingerprint,
        "fingerprint_digest": "sha256:" + hashlib.sha256(canon).hexdigest(),
    }


def attest(
    project: str,
    area: str,
    manifest_digest: str,
    out: str,
    max_age_s: int,
    summary: str,
    expected: str,
    events_since: str,
) -> int:
    """Записать area_attestation.

    Только если структурная проверка без нарушений и развёртывание не изменилось с начала проверки
    (`expected` — отпечаток, при котором выполнялись сетевые проверки).
    """
    result = inspect(project, area, manifest_digest)
    if result["problems"] or result["fingerprint_digest"] != expected:
        return 1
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


def events_after(since: float, net_id: str, ids: set[str]) -> list[str]:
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
        actor = ev.get("Actor") or {}
        action = str(ev.get("Action") or ev.get("status") or "")
        if action.startswith(IGNORED_ACTIONS):
            continue
        attrs = actor.get("Attributes") or {}
        if ev.get("Type") == "container" and actor.get("ID") in ids:
            found.append(f"container {action.split(':')[0]}")
        elif ev.get("Type") == "network" and (
            actor.get("ID") == net_id or attrs.get("container") in ids
        ):
            found.append(f"network {action}")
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
    try:
        expires = datetime.datetime.fromisoformat(doc["expires_at"])
    except (KeyError, ValueError):
        return invalid("срок действия не определён")
    if datetime.datetime.now(datetime.UTC) >= expires:
        return invalid("срок действия истёк")
    fp = result["fingerprint"]
    ids = {p["container_id"] for p in fp["participants"]}
    try:
        events = events_after(float(doc["events_since"]), fp["network"]["id"], ids)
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
        if len(argv) == 9 and argv[0] == "attest":
            return attest(
                argv[1], argv[2], argv[3], argv[4], int(argv[5]), argv[6], argv[7], argv[8]
            )
        if len(argv) == 5 and argv[0] == "verify":
            return verify(*argv[1:])
    except UnavailableError as exc:
        print(json.dumps({"unavailable": str(exc)}))
        return 2
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
