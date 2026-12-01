#!/usr/bin/env bash
# Проверка критериев приёмки T-004 внутри Ubuntu 24.04 (WSL2).
# Запуск: wsl -d Ubuntu-24.04 -u root -- bash infra/wsl/verify.sh
set -euo pipefail
echo "== OS";            . /etc/os-release; echo "${PRETTY_NAME}"; uname -r
echo "== Ресурсы";       nproc; free -h | sed -n '1,3p'
echo "== Docker";        docker version --format 'Client {{.Client.Version}} / Server {{.Server.Version}}'
echo "== Compose";       docker compose version
echo "== containerd";    containerd --version
echo "== DockerRootDir"; docker info --format '{{.DockerRootDir}} (storage driver: {{.Driver}})'
echo "== Docker API";    ls -l /var/run/docker.sock; if ss -ltnp | grep -q dockerd; then echo "TCP: ОТКРЫТ"; exit 1; else echo "TCP: не слушает"; fi
echo "== hello-world";   docker run --rm hello-world | grep -m1 'Hello from Docker!'
echo "== Compose smoke"
tmp="$(mktemp -d)"
cat > "${tmp}/compose.yaml" <<'EOF'
services:
  smoke:
    image: hello-world
EOF
docker compose -f "${tmp}/compose.yaml" -p nulltrace-smoke up --abort-on-container-exit 2>&1 | grep -m1 'Hello from Docker!'
docker compose -f "${tmp}/compose.yaml" -p nulltrace-smoke down --remove-orphans >/dev/null 2>&1
rm -rf "${tmp}"
echo "OK"
