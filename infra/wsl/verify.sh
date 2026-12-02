#!/usr/bin/env bash
# Проверка критериев приёмки T-004 внутри Ubuntu 24.04 (WSL2).
# Запуск из Windows:
#   wsl -d Ubuntu-24.04 -u root -- bash /mnt/d/Projects/NULLTRACE/infra/wsl/verify.sh
# Код выхода 0 означает, что все проверки пройдены. Любая ошибка завершает скрипт с ненулевым кодом.
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }

# shellcheck disable=SC1091
. /etc/os-release
echo "== Система"
echo "${PRETTY_NAME}; ядро $(uname -r)"
[ "${VERSION_ID}" = "24.04" ] || fail "ожидается Ubuntu 24.04"
ok "Ubuntu 24.04"

echo "== systemd"
[ "$(ps -p 1 -o comm=)" = "systemd" ] || fail "PID 1 не systemd"
state="$(systemctl is-system-running || true)"
echo "systemctl is-system-running: ${state}"
systemctl is-active --quiet docker.service     || fail "docker.service не активен"
systemctl is-active --quiet containerd.service || fail "containerd.service не активен"
ok "systemd, docker.service и containerd.service активны"

echo "== Ресурсы (ожидается: 6 CPU, около 8 ГБ памяти, swap 4 ГБ)"
cpus="$(nproc)"; mem_mb="$(free -m | awk '/^Mem:/ {print $2}')"; swap_mb="$(free -m | awk '/^Swap:/ {print $2}')"
echo "nproc=${cpus} mem_total=${mem_mb}MiB swap_total=${swap_mb}MiB"
[ "${cpus}" -eq 6 ] || fail "nproc=${cpus}, ожидалось 6"
[ "${mem_mb}" -ge 7500 ] && [ "${mem_mb}" -le 8192 ] || fail "память ${mem_mb} МиБ вне диапазона 7500–8192"
[ "${swap_mb}" -ge 4000 ] && [ "${swap_mb}" -le 4096 ] || fail "swap ${swap_mb} МиБ вне диапазона 4000–4096"
ok "лимиты WSL2 применены"

echo "== Версии"
docker version --format 'docker client {{.Client.Version}} / server {{.Server.Version}} (API {{.Server.APIVersion}})'
docker compose version
docker buildx version
containerd --version
runc --version | head -1

echo "== Каталоги данных (лежат в корневой ФС дистрибутива, то есть в ext4.vhdx)"
docker_root="$(docker info --format '{{.DockerRootDir}}')"
echo "DockerRootDir=${docker_root}; storage driver=$(docker info --format '{{.Driver}}')"
containerd_root="$(containerd config dump 2>/dev/null | awk -F'"' '/^root = / {print $2; exit}')"
echo "containerd root=${containerd_root:-/var/lib/containerd}"
root_src="$(findmnt -no SOURCE /)"
for d in "${docker_root}" "${containerd_root:-/var/lib/containerd}"; do
  src="$(findmnt -no SOURCE --target "${d}")"
  # Docker может делать bind-mount своего каталога; findmnt показывает его как /dev/sdX[/var/lib/docker].
  # Сравниваем устройство без части в скобках.
  [ "${src%%\[*}" = "${root_src%%\[*}" ] || fail "${d} находится не на устройстве корневой ФС (${src})"
  echo "${d} -> ${src}"
done
ok "Docker и containerd хранят данные в корневой ФС ${root_src} (ext4.vhdx дистрибутива)"

echo "== Docker API без сетевого доступа"
[ -S /var/run/docker.sock ] || fail "нет /var/run/docker.sock"
ls -l /var/run/docker.sock
if [ -f /etc/docker/daemon.json ] && grep -q '"hosts"' /etc/docker/daemon.json; then fail "daemon.json задаёт hosts"; fi
systemctl cat docker.service | grep -E '^ExecStart=' | grep -q 'tcp://' && fail "ExecStart содержит tcp://"
if ss -H -ltnp | grep -q -E 'dockerd|containerd'; then ss -ltnp | grep -E 'dockerd|containerd'; fail "dockerd/containerd слушает TCP"; fi
[ -z "${DOCKER_HOST:-}" ] || fail "задан DOCKER_HOST=${DOCKER_HOST}"
ok "Docker API доступен только через unix-сокет"

echo "== Smoke: hello-world"
out="$(docker run --rm hello-world)"
grep -q 'Hello from Docker!' <<<"${out}" || fail "hello-world не вывел ожидаемый текст"
ok "docker run hello-world"

echo "== Smoke: Docker Compose"
tmp="$(mktemp -d)"
trap 'docker compose -f "${tmp}/compose.yaml" -p nulltrace-smoke down --remove-orphans >/dev/null 2>&1 || true; rm -rf "${tmp}"' EXIT
cat > "${tmp}/compose.yaml" <<'EOF'
services:
  smoke:
    image: hello-world
    network_mode: none
EOF
cout="$(docker compose -f "${tmp}/compose.yaml" -p nulltrace-smoke up --abort-on-container-exit --exit-code-from smoke 2>&1)"
grep -q 'Hello from Docker!' <<<"${cout}" || { echo "${cout}"; fail "compose smoke не прошёл"; }
ok "docker compose up (hello-world, network_mode: none)"

echo "== Итог: ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ"
