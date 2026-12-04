#!/usr/bin/env python3
"""T-020 §10: проверка фактической конфигурации контейнеров NULLTRACE по `docker inspect`.

Политика (ожидаемые значения) задана ниже и совпадает с compose.yaml / compose.lab.yaml.
Для каждого контейнера проекта проверяются: непривилегированный пользователь; корневая ФС только
для чтения; CapDrop=[ALL] без CapAdd; no-new-privileges; не privileged; без устройств и общих
с хостом пространств имён; без Docker socket; точные лимиты CPU, памяти и PID; tmpfs только
с ограничением размера; только разрешённые volume и секреты; порты только на 127.0.0.1 и только
у backend/frontend; сети по сервисам. Сеть lab — internal.

Использование (C — `docker inspect` контейнеров проекта, N — `docker network inspect` его сетей):
  python3 -I hardening_check.py check app|lab C.json N.json
  python3 -I hardening_check.py selftest app|lab C.json N.json

`selftest` — положительный контроль: фактическая конфигурация проходит проверку, а каждое
искусственное ослабление (на копии JSON в памяти; контейнеры не меняются) обнаруживается.
Значения переменных окружения не выводятся.
"""

from __future__ import annotations

import copy
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

# ruff: noqa: S104, S108 - пути и адреса — значения политики, а не использование

MIB = 1024 * 1024
CPU = 1_000_000_000

# service: (NanoCpus, Memory, PidsLimit, порты, сети, volume (назначение), tmpfs, секреты)
POLICY: dict[str, dict[str, Any]] = {
    "migrate": {
        "cpus": 1 * CPU,
        "mem": 256 * MIB,
        "pids": 64,
        "ports": set(),
        "networks": None,
        "volumes": {"/data"},
        "tmpfs": {"/tmp"},
        "secrets": set(),
    },
    "backend": {
        "cpus": 2 * CPU,
        "mem": 1024 * MIB,
        "pids": 128,
        "ports": {"8000/tcp"},
        "networks": {"app"},
        "volumes": {"/data"},
        "tmpfs": {"/tmp"},
        "secrets": set(),
    },
    "frontend": {
        "cpus": 1 * CPU,
        "mem": 256 * MIB,
        "pids": 64,
        "ports": {"8080/tcp"},
        "networks": {"app"},
        "volumes": set(),
        "tmpfs": {"/tmp"},
        "secrets": set(),
    },
    "training-app": {
        "cpus": CPU // 2,
        "mem": 256 * MIB,
        "pids": 64,
        "ports": set(),
        "networks": {"lab"},
        "volumes": set(),
        "tmpfs": {"/tmp"},
        "secrets": {"lab_credentials"},
    },
    "lab-runner": {
        "cpus": 1 * CPU,
        "mem": 512 * MIB,
        "pids": 128,
        "ports": set(),
        "networks": {"lab"},
        "volumes": {"/run/nulltrace-lab"},
        "tmpfs": {"/tmp"},
        "secrets": {"lab_credentials", "zap_api_key"},
    },
    "zap": {
        "cpus": 2 * CPU,
        "mem": 2048 * MIB,
        "pids": 256,
        "ports": set(),
        "networks": {"lab"},
        "volumes": set(),
        "tmpfs": {"/home/zap", "/tmp"},
        "secrets": {"zap_api_key"},
    },
}
PROFILES = {
    "app": {"migrate", "backend", "frontend"},
    "lab": set(POLICY),
}
# В лабораторной конфигурации backend дополнительно получает volume сокета исполнителя.
LAB_EXTRA_VOLUMES = {"backend": {"/run/nulltrace-lab"}}
INTERNAL_NETWORKS = {"lab"}
ROOT_USERS = {"", "0", "root"}


def _user_is_root(user: str) -> bool:
    return user.split(":", 1)[0] in ROOT_USERS


def _short(name: str, project: str) -> str:
    prefix = f"{project}_"
    return name[len(prefix) :] if name.startswith(prefix) else name


def check_container(c: dict[str, Any], profile: str) -> tuple[str, list[str]]:
    labels = c.get("Config", {}).get("Labels") or {}
    service = labels.get("com.docker.compose.service", "?")
    project = labels.get("com.docker.compose.project", "")
    errors: list[str] = []
    policy = POLICY.get(service)
    if policy is None or service not in PROFILES[profile]:
        return service, [f"неожиданный сервис {service!r}"]
    hc = c.get("HostConfig", {})
    if _user_is_root(str(c.get("Config", {}).get("User", ""))):
        errors.append("пользователь root или не задан")
    if hc.get("ReadonlyRootfs") is not True:
        errors.append("корневая ФС доступна для записи")
    if hc.get("Privileged") is not False:
        errors.append("privileged")
    if hc.get("CapDrop") != ["ALL"]:
        errors.append(f"CapDrop={hc.get('CapDrop')}")
    if hc.get("CapAdd"):
        errors.append(f"CapAdd={hc.get('CapAdd')}")
    if "no-new-privileges:true" not in (hc.get("SecurityOpt") or []):
        errors.append("нет no-new-privileges")
    if hc.get("Devices"):
        errors.append("проброшены устройства")
    for key in ("PidMode", "IpcMode", "UTSMode", "UsernsMode", "NetworkMode", "CgroupnsMode"):
        if str(hc.get(key) or "") == "host":
            errors.append(f"{key}=host")
    for key, want in (
        ("NanoCpus", policy["cpus"]),
        ("Memory", policy["mem"]),
        ("PidsLimit", policy["pids"]),
    ):
        if hc.get(key) != want:
            errors.append(f"{key}={hc.get(key)} (ожидается {want})")
    tmpfs = hc.get("Tmpfs") or {}
    if set(tmpfs) != policy["tmpfs"]:
        errors.append(f"tmpfs={sorted(tmpfs)} (ожидается {sorted(policy['tmpfs'])})")
    for path, opts in tmpfs.items():
        if "size=" not in (opts or ""):
            errors.append(f"tmpfs {path} без ограничения размера")
    volumes: set[str] = set()
    secrets: set[str] = set()
    for m in c.get("Mounts") or []:
        src, dst = str(m.get("Source", "")), str(m.get("Destination", ""))
        if "docker.sock" in src or "docker.sock" in dst:
            errors.append("смонтирован Docker socket")
        elif m.get("Type") == "volume":
            volumes.add(dst)
        elif m.get("Type") == "bind" and dst.startswith("/run/secrets/"):
            secrets.add(dst.removeprefix("/run/secrets/"))
            if m.get("RW") is not False:
                errors.append(f"секрет {dst} доступен для записи")
        else:
            errors.append(f"неожиданное монтирование {m.get('Type')}:{dst}")
    want_volumes = set(policy["volumes"])
    if profile == "lab":
        want_volumes |= LAB_EXTRA_VOLUMES.get(service, set())
    if volumes != want_volumes:
        errors.append(f"volumes={sorted(volumes)} (ожидается {sorted(want_volumes)})")
    if secrets != policy["secrets"]:
        errors.append(f"секреты={sorted(secrets)} (ожидается {sorted(policy['secrets'])})")
    bindings = hc.get("PortBindings") or {}
    if set(bindings) != policy["ports"]:
        errors.append(f"порты={sorted(bindings)} (ожидается {sorted(policy['ports'])})")
    for port, items in bindings.items():
        for b in items or []:
            if b.get("HostIp") != "127.0.0.1":
                errors.append(f"порт {port} опубликован на {b.get('HostIp') or '0.0.0.0'}")
    nets = c.get("NetworkSettings", {}).get("Networks") or {}
    if policy["networks"] is None:
        if hc.get("NetworkMode") != "none" or set(nets) - {"none"}:
            errors.append(f"сеть {hc.get('NetworkMode')} (ожидается none)")
    else:
        got = {_short(n, project) for n in nets}
        if got != policy["networks"]:
            errors.append(f"сети={sorted(got)} (ожидается {sorted(policy['networks'])})")
    return service, errors


def check_networks(networks: list[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    for n in networks:
        labels = n.get("Labels") or {}
        short = labels.get("com.docker.compose.network", n.get("Name", "?"))
        if short in INTERNAL_NETWORKS and n.get("Internal") is not True:
            errors.append(f"сеть {short}: Internal={n.get('Internal')}")
    return errors


def run_check(
    profile: str,
    containers: list[dict[str, Any]],
    networks: list[dict[str, Any]],
    verbose: bool = True,
) -> list[str]:
    problems: list[str] = []
    seen: set[str] = set()
    for c in containers:
        service, errors = check_container(c, profile)
        seen.add(service)
        problems += [f"{service}: {e}" for e in errors]
        if verbose and not errors:
            hc = c["HostConfig"]
            print(
                f"OK:   {service}: user={c['Config']['User']}, read_only, CapDrop=[ALL], "
                f"no-new-privileges, cpus={hc['NanoCpus'] / CPU:g}, "
                f"mem={hc['Memory'] // MIB}MiB, pids={hc['PidsLimit']}, "
                f"tmpfs={sorted(hc.get('Tmpfs') or {})}"
            )
    for missing in sorted(PROFILES[profile] - seen):
        problems.append(f"{missing}: контейнер не найден")
    problems += check_networks(networks)
    if profile == "lab" and not any(
        (n.get("Labels") or {}).get("com.docker.compose.network") == "lab" for n in networks
    ):
        problems.append("сеть lab не найдена")
    return problems


def _first(containers: list[dict[str, Any]], service: str) -> dict[str, Any]:
    for c in containers:
        if (c["Config"].get("Labels") or {}).get("com.docker.compose.service") == service:
            return c
    raise SystemExit(f"selftest: нет контейнера {service}")


Mutation = tuple[str, str, Callable[[dict[str, Any]], None]]


def _secrets_rw(c: dict[str, Any]) -> None:
    for m in c["Mounts"]:
        if m["Destination"].startswith("/run/secrets/"):
            m["RW"] = True


def mutations(profile: str) -> list[Mutation]:
    def hc(key: str, value: Any) -> Callable[[dict[str, Any]], None]:
        return lambda c: c["HostConfig"].__setitem__(key, value)

    items: list[Mutation] = [
        ("backend", "root", lambda c: c["Config"].__setitem__("User", "0")),
        ("backend", "rw-rootfs", hc("ReadonlyRootfs", False)),
        ("frontend", "privileged", hc("Privileged", True)),
        ("backend", "capdrop", hc("CapDrop", None)),
        ("backend", "capadd", hc("CapAdd", ["NET_ADMIN"])),
        ("frontend", "no-nnp", hc("SecurityOpt", [])),
        ("backend", "device", hc("Devices", [{"PathOnHost": "/dev/fuse"}])),
        ("backend", "pid-host", hc("PidMode", "host")),
        ("backend", "no-mem", hc("Memory", 0)),
        ("frontend", "no-cpu", hc("NanoCpus", 0)),
        ("backend", "no-pids", hc("PidsLimit", None)),
        ("backend", "tmpfs-unbounded", hc("Tmpfs", {"/tmp": ""})),
        (
            "backend",
            "docker-sock",
            lambda c: c["Mounts"].append(
                {
                    "Type": "bind",
                    "Source": "/var/run/docker.sock",
                    "Destination": "/var/run/docker.sock",
                    "RW": True,
                }
            ),
        ),
        (
            "frontend",
            "extra-bind",
            lambda c: c["Mounts"].append(
                {"Type": "bind", "Source": "/", "Destination": "/host", "RW": False}
            ),
        ),
        (
            "backend",
            "port-all-ifaces",
            hc("PortBindings", {"8000/tcp": [{"HostIp": "", "HostPort": "8000"}]}),
        ),
        (
            "frontend",
            "extra-port",
            hc(
                "PortBindings",
                {
                    "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
                    "9090/tcp": [{"HostIp": "127.0.0.1", "HostPort": "9090"}],
                },
            ),
        ),
        ("migrate", "migrate-network", hc("NetworkMode", "bridge")),
        (
            "backend",
            "secret-in-backend",
            lambda c: c["Mounts"].append(
                {
                    "Type": "bind",
                    "Source": "/x",
                    "Destination": "/run/secrets/lab_credentials",
                    "RW": False,
                }
            ),
        ),
    ]
    if profile == "lab":
        items += [
            ("zap", "zap-port", hc("PortBindings", {"8090/tcp": [{"HostIp": "127.0.0.1"}]})),
            (
                "training-app",
                "lab-in-app-net",
                lambda c: c["NetworkSettings"]["Networks"].__setitem__(
                    f"{c['Config']['Labels']['com.docker.compose.project']}_app", {}
                ),
            ),
            (
                "zap",
                "zap-no-tmpfs-limit",
                lambda c: c["HostConfig"]["Tmpfs"].__setitem__("/home/zap", "uid=1000"),
            ),
            ("lab-runner", "secret-rw", _secrets_rw),
        ]
    return items


def selftest(profile: str, containers: list[dict[str, Any]], networks: list[dict[str, Any]]) -> int:
    base = run_check(profile, containers, networks, verbose=False)
    if base:
        print("FAIL: исходная конфигурация не проходит проверку:", *base, sep="\n  ")
        return 1
    failed = 0
    for service, name, mutate in mutations(profile):
        mutated = copy.deepcopy(containers)
        mutate(_first(mutated, service))
        if run_check(profile, mutated, networks, verbose=False):
            print(f"OK:   ослабление {name} ({service}) обнаружено")
        else:
            print(f"FAIL: ослабление {name} ({service}) не обнаружено")
            failed += 1
    nets = copy.deepcopy(networks)
    for n in nets:
        if (n.get("Labels") or {}).get("com.docker.compose.network") in INTERNAL_NETWORKS:
            n["Internal"] = False
    if profile == "lab":
        if run_check(profile, containers, nets, verbose=False):
            print("OK:   ослабление lab-not-internal обнаружено")
        else:
            print("FAIL: ослабление lab-not-internal не обнаружено")
            failed += 1
    missing = [
        c
        for c in containers
        if c["Config"]["Labels"].get("com.docker.compose.service") != "frontend"
    ]
    if run_check(profile, missing, networks, verbose=False):
        print("OK:   отсутствие контейнера frontend обнаружено")
    else:
        print("FAIL: отсутствие контейнера не обнаружено")
        failed += 1
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    if len(argv) != 5 or argv[1] not in {"check", "selftest"} or argv[2] not in PROFILES:
        print(__doc__, file=sys.stderr)
        return 2
    containers = json.loads(Path(argv[3]).read_text(encoding="utf-8"))
    networks = json.loads(Path(argv[4]).read_text(encoding="utf-8"))
    if argv[1] == "selftest":
        return selftest(argv[2], containers, networks)
    problems = run_check(argv[2], containers, networks)
    for p in problems:
        print(f"FAIL: {p}")
    if not problems:
        print(f"OK:   hardening ({argv[2]}): {len(containers)} контейнеров соответствуют политике")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
