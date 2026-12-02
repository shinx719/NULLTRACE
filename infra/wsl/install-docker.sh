#!/usr/bin/env bash
# Установка Docker Engine и плагина Docker Compose в Ubuntu 24.04 (WSL2)
# из официального apt-репозитория Docker (docs.docker.com/engine/install/ubuntu/).
# Решение D-006.
# Запуск из Windows:
#   wsl -d Ubuntu-24.04 -u root -- bash /mnt/d/Projects/NULLTRACE/infra/wsl/install-docker.sh [<linux-user>]
#
# Что делает скрипт:
#   - проверяет, что это Ubuntu 24.04 и что запущен systemd;
#   - скачивает ключ Docker только по HTTPS и сверяет его отпечаток;
#   - ставит docker-ce, docker-ce-cli, containerd.io, docker-buildx-plugin, docker-compose-plugin;
#   - НЕ открывает Docker API по сети (только unix-сокет) и проверяет это;
#   - если передан <linux-user>, добавляет его в группу docker (внутри WSL это равносильно root).
# Скрипт можно запускать повторно.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

DOCKER_GPG_FPR="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
KEYRING="/etc/apt/keyrings/docker.asc"
TARGET_USER="${1:-}"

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

if [ -n "${TARGET_USER}" ]; then
  id "${TARGET_USER}" >/dev/null 2>&1 || die "пользователь ${TARGET_USER} не найден"
fi

apt-get update
apt-get install -y ca-certificates curl gnupg iproute2

install -m 0755 -d /etc/apt/keyrings
tmpkey="$(mktemp)"
trap 'rm -f "${tmpkey}"' EXIT
curl --proto '=https' --tlsv1.2 -fsSL https://download.docker.com/linux/ubuntu/gpg -o "${tmpkey}"

ACTUAL_FPR="$(gpg --batch --show-keys --with-colons "${tmpkey}" 2>/dev/null | awk -F: '/^fpr:/ {print $10; exit}')"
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

# Docker API — только unix-сокет.
if [ -f /etc/docker/daemon.json ] && grep -q '"hosts"' /etc/docker/daemon.json; then
  die "в /etc/docker/daemon.json задан параметр hosts; ожидается только unix-сокет по умолчанию"
fi
if systemctl cat docker.service | grep -E '^ExecStart=' | grep -q 'tcp://'; then
  die "в ExecStart службы docker указан tcp-хост"
fi
if ss -H -ltnp | grep -q -E 'dockerd|containerd'; then
  ss -ltnp | grep -E 'dockerd|containerd' >&2
  die "dockerd/containerd слушает TCP-порт"
fi
echo "Docker API: только unix-сокет /var/run/docker.sock, TCP-портов у dockerd и containerd нет"

if [ -n "${TARGET_USER}" ]; then
  usermod -aG docker "${TARGET_USER}"
  echo "Пользователь ${TARGET_USER} добавлен в группу docker (новые сессии WSL)"
fi

docker version
docker compose version
