#!/usr/bin/env bash
# Проверка критериев приёмки T-004 внутри Ubuntu 24.04 (WSL2).
# Запуск из корня репозитория в Windows (wsl.exe наследует текущий каталог):
#   wsl -d Ubuntu-24.04 -u root -- bash infra/wsl/verify.sh
# Код выхода 0 означает, что все проверки пройдены. Любая ошибка завершает скрипт с ненулевым кодом.
#
# Правило скрипта: вывод каждой команды сначала полностью сохраняется в переменную, код выхода
# проверяется явно, и только потом вывод анализируется. Конвейеров `cmd | grep -q` / `| head` нет:
# под pipefail они дают ложные результаты из-за SIGPIPE.
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }

# capture VAR cmd args... — сохранить stdout+stderr команды в VAR; при ненулевом коде — FAIL.
capture() {
  local __var="$1"; shift
  local __out __rc=0
  __out="$("$@" 2>&1)" || __rc=$?
  [ "${__rc}" -eq 0 ] || { printf '%s\n' "${__out}" >&2; fail "команда '$*' завершилась с кодом ${__rc}"; }
  printf -v "${__var}" '%s' "${__out}"
}

# contains HAYSTACK NEEDLE — проверка подстроки без внешних процессов.
contains() { [[ "$1" == *"$2"* ]]; }

# shellcheck disable=SC1091
. /etc/os-release
echo "== Система"
capture kernel uname -r
echo "${PRETTY_NAME}; ядро ${kernel}"
[ "${VERSION_ID}" = "24.04" ] || fail "ожидается Ubuntu 24.04"
ok "Ubuntu 24.04"

echo "== systemd"
capture pid1 ps -p 1 -o comm=
[ "${pid1}" = "systemd" ] || fail "PID 1 = '${pid1}', ожидался systemd"
state="$(systemctl is-system-running 2>&1)" || true   # degraded возвращает ненулевой код; значение выводим
echo "systemctl is-system-running: ${state}"
capture docker_active systemctl is-active docker.service
capture containerd_active systemctl is-active containerd.service
[ "${docker_active}" = "active" ] && [ "${containerd_active}" = "active" ] || fail "службы не активны"
ok "systemd, docker.service и containerd.service активны"

echo "== Ресурсы (ожидается: 6 CPU, около 8 ГБ памяти, swap 4 ГБ)"
capture cpus nproc
mem_mb=0; swap_mb=0
while read -r name total _; do
  case "${name}" in Mem:) mem_mb="${total}";; Swap:) swap_mb="${total}";; esac
done < <(free -m)
echo "nproc=${cpus} mem_total=${mem_mb}MiB swap_total=${swap_mb}MiB"
[ "${cpus}" -eq 6 ] || fail "nproc=${cpus}, ожидалось 6"
{ [ "${mem_mb}" -ge 7500 ] && [ "${mem_mb}" -le 8192 ]; } || fail "память ${mem_mb} МиБ вне диапазона 7500–8192"
{ [ "${swap_mb}" -ge 4000 ] && [ "${swap_mb}" -le 4096 ]; } || fail "swap ${swap_mb} МиБ вне диапазона 4000–4096"
ok "лимиты WSL2 применены"

echo "== Версии"
capture v_docker docker version --format 'docker client {{.Client.Version}} / server {{.Server.Version}} (API {{.Server.APIVersion}})'
capture v_compose docker compose version
capture v_buildx docker buildx version
capture v_containerd containerd --version
capture v_runc runc --version
printf '%s\n' "${v_docker}" "${v_compose}" "${v_buildx}" "${v_containerd}" "${v_runc%%$'\n'*}"
capture v_pkgs dpkg-query -W -f='${Package} ${Version}\n' docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
printf '%s\n' "${v_pkgs}"

echo "== Каталоги данных (лежат в корневой ФС дистрибутива, то есть в ext4.vhdx)"
capture docker_root docker info --format '{{.DockerRootDir}}'
capture docker_driver docker info --format '{{.Driver}}'
echo "DockerRootDir=${docker_root}; storage driver=${docker_driver}"
capture containerd_cfg containerd config dump
containerd_root="/var/lib/containerd"
while IFS= read -r line; do
  if [[ "${line}" =~ ^root\ =\ \"(.*)\"$ ]]; then containerd_root="${BASH_REMATCH[1]}"; break; fi
done <<<"${containerd_cfg}"
echo "containerd root=${containerd_root}"
capture root_src findmnt -no SOURCE /
for d in "${docker_root}" "${containerd_root}"; do
  capture src findmnt -no SOURCE --target "${d}"
  # Docker может делать bind-mount своего каталога; findmnt показывает /dev/sdX[/var/lib/docker].
  [ "${src%%\[*}" = "${root_src%%\[*}" ] || fail "${d} находится не на устройстве корневой ФС (${src})"
  echo "${d} -> ${src}"
done
ok "Docker и containerd хранят данные в корневой ФС ${root_src} (ext4.vhdx дистрибутива)"

echo "== Docker API без сетевого доступа"
[ -S /var/run/docker.sock ] || fail "нет /var/run/docker.sock"
capture sock_ls ls -l /var/run/docker.sock
echo "${sock_ls}"
if [ -f /etc/docker/daemon.json ]; then
  capture daemon_json cat /etc/docker/daemon.json
  ! contains "${daemon_json}" '"hosts"' || fail "daemon.json задаёт hosts"
fi
capture unit systemctl cat docker.service
while IFS= read -r line; do
  if [[ "${line}" == ExecStart=* ]] && contains "${line}" "tcp://"; then fail "ExecStart содержит tcp://"; fi
done <<<"${unit}"
capture listen ss -H -ltnp
echo "TCP LISTEN:"; printf '%s\n' "${listen:-<нет>}"
if contains "${listen}" "dockerd" || contains "${listen}" "containerd"; then fail "dockerd/containerd слушает TCP"; fi
[ -z "${DOCKER_HOST:-}" ] || fail "задан DOCKER_HOST=${DOCKER_HOST}"
ok "Docker API доступен только через unix-сокет"

echo "== Smoke: hello-world"
capture hw docker run --rm hello-world
contains "${hw}" "Hello from Docker!" || { printf '%s\n' "${hw}"; fail "hello-world не вывел ожидаемый текст"; }
ok "docker run hello-world"

echo "== Smoke: Docker Compose"
tmp="$(mktemp -d)"
cleanup() { docker compose -f "${tmp}/compose.yaml" -p nulltrace-smoke down --remove-orphans >/dev/null 2>&1 || true; rm -rf "${tmp}"; }
trap cleanup EXIT
cat > "${tmp}/compose.yaml" <<'EOF'
services:
  smoke:
    image: hello-world
    network_mode: none
EOF
capture cout docker compose -f "${tmp}/compose.yaml" -p nulltrace-smoke up --abort-on-container-exit --exit-code-from smoke
contains "${cout}" "Hello from Docker!" || { printf '%s\n' "${cout}"; fail "compose smoke не прошёл"; }
ok "docker compose up (hello-world, network_mode: none)"

echo "== Итог: ВСЕ ПРОВЕРКИ ПРОЙДЕНЫ"
