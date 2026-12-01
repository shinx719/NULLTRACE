#!/usr/bin/env bash
# Установка Docker Engine + Docker Compose plugin в Ubuntu 24.04 (WSL2)
# из официального apt-репозитория Docker (docs.docker.com/engine/install/ubuntu/).
# Решение D-006. Запуск: wsl -d Ubuntu-24.04 -u root -- bash infra/wsl/install-docker.sh <linux-user>
#
# Что делает скрипт:
#   - проверяет, что это Ubuntu 24.04 и systemd включён;
#   - добавляет ключ Docker и проверяет его отпечаток;
#   - ставит docker-ce, docker-ce-cli, containerd.io, docker-buildx-plugin, docker-compose-plugin;
#   - НЕ открывает Docker API по сети (только unix-сокет), проверяет это;
#   - по желанию добавляет пользователя в группу docker (это равносильно root внутри WSL).
set -euo pipefail

DOCKER_GPG_FPR="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
TARGET_USER="${1:-}"

[ "$(id -u)" -eq 0 ] || { echo "Нужен root (wsl -u root)"; exit 1; }

. /etc/os-release
[ "${ID}" = "ubuntu" ] && [ "${VERSION_ID}" = "24.04" ] || { echo "Ожидается Ubuntu 24.04, найдено ${ID} ${VERSION_ID}"; exit 1; }

if [ "$(ps -p 1 -o comm=)" != "systemd" ]; then
  echo "systemd не запущен. Добавьте в /etc/wsl.conf:"
  echo "  [boot]"
  echo "  systemd=true"
  echo "затем в Windows: wsl --shutdown, и запустите скрипт снова."
  exit 1
fi

apt-get update
apt-get install -y ca-certificates curl gnupg

install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc

ACTUAL_FPR="$(gpg --show-keys --with-colons /etc/apt/keyrings/docker.asc | awk -F: '/^fpr:/ {print $10; exit}')"
if [ "${ACTUAL_FPR}" != "${DOCKER_GPG_FPR}" ]; then
  echo "Отпечаток ключа Docker не совпадает: ${ACTUAL_FPR}"; rm -f /etc/apt/keyrings/docker.asc; exit 1
fi
echo "Отпечаток ключа Docker подтверждён: ${ACTUAL_FPR}"

cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: ${UBUNTU_CODENAME:-$VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF

apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker.service containerd.service

# Docker API — только unix-сокет. Отказ, если где-то настроен TCP.
if [ -f /etc/docker/daemon.json ] && grep -q 'tcp://' /etc/docker/daemon.json; then
  echo "ОШИБКА: в /etc/docker/daemon.json указан tcp-хост"; exit 1
fi
if ss -ltnp | grep -q dockerd; then
  echo "ОШИБКА: dockerd слушает TCP-порт"; ss -ltnp | grep dockerd; exit 1
fi
echo "Docker API: только unix-сокет, TCP-порты dockerd не открыты"

if [ -n "${TARGET_USER}" ]; then
  id "${TARGET_USER}" >/dev/null
  usermod -aG docker "${TARGET_USER}"
  echo "Пользователь ${TARGET_USER} добавлен в группу docker"
fi

docker version
docker compose version
