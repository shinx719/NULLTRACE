#!/usr/bin/env bash
# Установка Docker Engine и плагина Docker Compose в Ubuntu 24.04 (WSL2)
# из официального apt-репозитория Docker (docs.docker.com/engine/install/ubuntu/).
# Решение D-006.
# Запуск из корня репозитория в Windows (wsl.exe наследует текущий каталог):
#   wsl -d Ubuntu-24.04 -u root -- bash infra/wsl/install-docker.sh
#
# Что делает скрипт:
#   - проверяет, что это Ubuntu 24.04 и что запущен systemd;
#   - скачивает ключ Docker только по HTTPS и сверяет его отпечаток;
#   - ставит docker-ce, docker-ce-cli, containerd.io, docker-buildx-plugin, docker-compose-plugin;
#   - НЕ открывает Docker API по сети (только unix-сокет) и проверяет это;
#   - НЕ добавляет пользователей в группу docker (D-009 отклонён): docker запускается через
#     `wsl -d Ubuntu-24.04 -u root -- docker ...` или `sudo docker ...`.
# Скрипт можно запускать повторно.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

DOCKER_GPG_FPR="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
KEYRING="/etc/apt/keyrings/docker.asc"

die() { echo "ОШИБКА: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "нужен root (wsl -u root)"

# shellcheck disable=SC1091
. /etc/os-release
[ "${ID:-}" = "ubuntu" ] && [ "${VERSION_ID:-}" = "24.04" ] \
  || die "ожидается Ubuntu 24.04, найдено ${ID:-?} ${VERSION_ID:-?}"

if [ "$(ps -p 1 -o comm=)" != "systemd" ]; then
  echo "systemd не запущен. Добавьте в /etc/wsl.conf:"
  echo "  [boot]"
  echo "  systemd=true"
  echo "затем в Windows выполните 'wsl --shutdown' и запустите скрипт снова."
  exit 1
fi

apt-get update
apt-get install -y ca-certificates curl gnupg iproute2

install -m 0755 -d /etc/apt/keyrings
tmpkey="$(mktemp)"
trap 'rm -f "${tmpkey}"' EXIT
curl --proto '=https' --tlsv1.2 -fsSL https://download.docker.com/linux/ubuntu/gpg -o "${tmpkey}"

key_info="$(gpg --batch --show-keys --with-colons "${tmpkey}" 2>/dev/null)" || die "gpg не смог прочитать ключ"
ACTUAL_FPR=""
while IFS=: read -r rtype _ _ _ _ _ _ _ _ rfpr _; do
  if [ "${rtype}" = "fpr" ]; then ACTUAL_FPR="${rfpr}"; break; fi
done <<<"${key_info}"
[ "${ACTUAL_FPR}" = "${DOCKER_GPG_FPR}" ] || die "отпечаток ключа Docker не совпадает: '${ACTUAL_FPR}'"
install -m 0644 "${tmpkey}" "${KEYRING}"
echo "Отпечаток ключа Docker подтверждён: ${ACTUAL_FPR}"

cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: ${UBUNTU_CODENAME:-$VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: ${KEYRING}
EOF

apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now containerd.service docker.service

# Docker API — только unix-сокет. Вывод команд сохраняется полностью, коды выхода проверяются явно.
if [ -f /etc/docker/daemon.json ]; then
  daemon_json="$(cat /etc/docker/daemon.json)" || die "не удалось прочитать daemon.json"
  [[ "${daemon_json}" != *'"hosts"'* ]] || die "в /etc/docker/daemon.json задан hosts; ожидается только unix-сокет"
fi
unit="$(systemctl cat docker.service)" || die "systemctl cat docker.service завершился с ошибкой"
while IFS= read -r line; do
  if [[ "${line}" == ExecStart=* && "${line}" == *tcp://* ]]; then die "в ExecStart службы docker указан tcp-хост"; fi
done <<<"${unit}"
listen="$(ss -H -ltnp)" || die "ss завершился с ошибкой"
if [[ "${listen}" == *dockerd* || "${listen}" == *containerd* ]]; then
  printf '%s\n' "${listen}" >&2
  die "dockerd/containerd слушает TCP-порт"
fi
echo "Docker API: только unix-сокет /var/run/docker.sock, TCP-портов у dockerd и containerd нет"

docker version
docker compose version
