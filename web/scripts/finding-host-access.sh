#!/usr/bin/env bash
# Проверка находки v0.1.0 (T-024, архитектура v0.2.0 §6.8): доступность синтетической службы хоста из обычной
# internal-сети (как сеть lab v0.1.0) и из internal-сети с режимом шлюза isolated.
#   sudo bash web/scripts/finding-host-access.sh            # из корня репозитория, на хосте Docker
#
# Все ресурсы временные (префикс nt-v02dev-finding-<pid>) и удаляются при любом исходе. На хосте запускается
# только синтетическая «канарейка» (web/probe/probe.py serve) на случайном порту с случайным маркером;
# реальные службы хоста не опрашиваются. Рабочие ресурсы v0.1.0 не изменяются: сеть nulltrace_lab только
# читается (docker network inspect, ip addr), если существует.
# Требуется образ зонда nulltrace-area-probe:v02dev (bash web/scripts/area-check.sh build).
# Код выхода: 0 — проверка выполнена (результат — в выводе); 2 — проверку выполнить не удалось.
set -euo pipefail
cd "$(dirname "$0")/../.."
PROBE_IMAGE="${PROBE_IMAGE:-nulltrace-area-probe:v02dev}"
P="nt-v02dev-finding-$$"
PORT=$((39000 + RANDOM % 900))
MARKER="NTCANARY$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
CANARY_PID=""

cleanup() {
  set +e
  [ -n "${CANARY_PID}" ] && kill "${CANARY_PID}" 2>/dev/null
  docker network rm "${P}-internal" "${P}-isolated" >/dev/null 2>&1
}
trap cleanup EXIT

docker image inspect "${PROBE_IMAGE}" >/dev/null 2>&1 || { echo "FAIL: нет образа ${PROBE_IMAGE}" >&2; exit 2; }
echo "Docker Engine $(docker version --format '{{.Server.Version}}'); ядро $(uname -r)"

# Сеть как lab v0.1.0 (compose.lab.yaml: driver bridge, internal: true).
docker network create --internal --label org.nulltrace.test=finding "${P}-internal" >/dev/null
# Сеть области оценки v0.2.0.
if ! docker network create --internal --label org.nulltrace.test=finding \
  -o com.docker.network.bridge.gateway_mode_ipv4=isolated \
  -o com.docker.network.bridge.gateway_mode_ipv6=isolated "${P}-isolated" >/dev/null; then
  echo "BLOCKER: Docker Engine не создал сеть с gateway_mode isolated" >&2
  exit 2
fi

bridge_of() {
  local id; id="$(docker network inspect -f '{{.Id}}' "$1")"
  docker network inspect -f '{{index .Options "com.docker.network.bridge.name"}}' "$1" | grep . || echo "br-${id:0:12}"
}
addrs_of() { ip -o addr show dev "$1" 2>/dev/null | awk '{print $3, $4}' | tr '\n' ' '; }

python3 web/probe/probe.py serve "${PORT}" "${MARKER}" &
CANARY_PID=$!
sleep 0.5
kill -0 "${CANARY_PID}" || { echo "FAIL: канарейка не запустилась" >&2; exit 2; }

probe() {  # сеть, команда...
  docker run --rm --network "$1" --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    --memory 64m --pids-limit 32 "${PROBE_IMAGE}" python3 /opt/nt-probe/probe.py "${@:2}"
}

echo
echo "Синтетическая служба хоста: 0.0.0.0:${PORT} (маркер сгенерирован случайно)"
HOST_IPS="$(ip -o -4 addr show scope global | awk '{split($4,a,"/"); print $2"="a[1]}' | tr '\n' ' ')"
for net in internal isolated; do
  n="${P}-${net}"
  br="$(bridge_of "${n}")"
  # Для isolated Docker не назначает шлюз; шаблон выводит для пустого значения «invalid IP».
  gw="$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' "${n}" | tr ' ' '\n' \
    | grep -E '^[0-9a-f.:]+$' | head -n1 || true)"
  echo
  echo "== сеть ${net}: Internal=$(docker network inspect -f '{{.Internal}}' "${n}")" \
    "gateway_mode_ipv4=$(docker network inspect -f '{{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}' "${n}")"
  echo "   мост ${br}: адреса на хосте: [$(addrs_of "${br}")]; IPAM gateway: [${gw}]"
  echo "   маршрут по умолчанию в контейнере: $(probe "${n}" route)"
  targets="${HOST_IPS}"
  [ -n "${gw}" ] && targets="bridge-gateway=${gw} ${targets}"
  for t in ${targets}; do
    name="${t%%=*}"; ip="${t#*=}"
    res="$(probe "${n}" banner "${ip}" "${PORT}" 2)"
    case "${res}" in
      "OPEN ${MARKER}") verdict="ДОСТУПНА (маркер получен)";;
      OPEN*) verdict="ДОСТУПНА (маркер не совпал)";;
      REFUSED) verdict="адрес достижим (отказ соединения)";;
      *) verdict="недоступна (${res})";;
    esac
    printf '   канарейка через %-18s %-16s → %s\n' "${name}" "${ip}" "${verdict}"
  done
done

echo
if docker network inspect nulltrace_lab >/dev/null 2>&1; then
  br="$(bridge_of nulltrace_lab)"
  echo "== сеть nulltrace_lab v0.1.0 (только чтение): Internal=$(docker network inspect -f '{{.Internal}}' nulltrace_lab)" \
    "gateway_mode_ipv4=[$(docker network inspect -f '{{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}}' nulltrace_lab)]"
  echo "   мост ${br}: адреса на хосте: [$(addrs_of "${br}")]"
else
  echo "== сеть nulltrace_lab v0.1.0 на этом хосте отсутствует (статическая проверка пропущена)"
fi
