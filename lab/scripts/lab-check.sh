#!/usr/bin/env bash
# Проверка NULLTRACE Training Lab (T-014): изоляция, hardening, ресурсы, транспорт, сценарии,
# остановка, тайм-аут, потеря связи, восстановление и отсутствие секретов в журналах и хранилищах.
#
# Запуск из корня репозитория при поднятой лаборатории:
#   bash lab/scripts/generate-lab-secrets.sh
#   docker compose -f compose.yaml -f compose.lab.yaml up --build --detach --wait
#   bash lab/scripts/lab-check.sh
#
# Сетевые отрицательные проверки используют только контролируемые локальные ресурсы
# (контейнеры этого проекта и таблицы маршрутизации), внешние системы не затрагиваются.
set -euo pipefail

dc() { docker compose -f compose.yaml -f compose.lab.yaml "$@"; }

# Временные файлы проверки удаляются при любом исходе (C4).
WORKDIR="$(mktemp -d)"
cleanup() { rm -rf "${WORKDIR}"; }
trap cleanup EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }

cid() { local id; id="$(dc ps -q "$1")"; [ -n "${id}" ] || fail "контейнер $1 не найден"; printf '%s' "${id}"; }
TA="$(cid training-app)"; LR="$(cid lab-runner)"; BE="$(cid backend)"; FE="$(cid frontend)"
PROJECT="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "${TA}")"
LAB_NET="${PROJECT}_lab"; APP_NET="${PROJECT}_app"

nets() { docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$1"; }
pyexec() { docker exec -i "$1" python - "${@:2}"; }

# --- 1. Сети и порты ----------------------------------------------------------------------------
[ "$(nets "${TA}")" = "${LAB_NET} " ] || fail "training-app: сети '$(nets "${TA}")'"
[ "$(nets "${LR}")" = "${LAB_NET} " ] || fail "lab-runner: сети '$(nets "${LR}")'"
[[ "$(nets "${BE}")" != *"${LAB_NET}"* ]] || fail "backend подключён к сети lab"
[[ "$(nets "${FE}")" != *"${LAB_NET}"* ]] || fail "frontend подключён к сети lab"
[[ "$(nets "${LR}")" != *"${APP_NET}"* ]] || fail "lab-runner подключён к сети app"
for c in "${TA}" "${LR}"; do
  [ "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "${c}")" = "{}" ] || fail "у контейнера лаборатории есть опубликованные порты"
done
[ "$(docker network inspect -f '{{.Internal}}' "${LAB_NET}")" = "true" ] || fail "сеть lab не internal"
ipv6="$(docker network inspect -f '{{.EnableIPv6}}' "${LAB_NET}")"
ok "сети: training-app и lab-runner только в ${LAB_NET} (internal=true, IPv6=${ipv6}); backend/frontend не в lab; портов на хосте нет"

# --- 2. Hardening, ресурсы, монтирования ---------------------------------------------------------
check_container() {  # name cid nanocpus memory pids
  local name="$1" c="$2" fmt out
  fmt='{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.Privileged}}|{{.HostConfig.CapDrop}}|{{.HostConfig.SecurityOpt}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.Memory}}|{{.HostConfig.PidsLimit}}|{{range .Mounts}}{{.Type}}:{{.Destination}};{{end}}|{{json .HostConfig.Tmpfs}}'
  out="$(docker inspect -f "${fmt}" "${c}")"
  IFS='|' read -r user ro priv cap secopt cpu mem pids mounts tmpfs <<<"${out}"
  [ -n "${user}" ] && [ "${user}" != "0" ] && [ "${user}" != "root" ] || fail "${name}: пользователь '${user}'"
  [ "${ro}" = "true" ] && [ "${priv}" = "false" ] && [ "${cap}" = "[ALL]" ] || fail "${name}: ro=${ro} priv=${priv} cap=${cap}"
  [[ "${secopt}" == *"no-new-privileges:true"* ]] || fail "${name}: ${secopt}"
  [ "${cpu}" = "$3" ] && [ "${mem}" = "$4" ] && [ "${pids}" = "$5" ] || fail "${name}: ресурсы cpu=${cpu} mem=${mem} pids=${pids}"
  [[ "${mounts}" != *docker.sock* ]] || fail "${name}: смонтирован Docker socket"
  [[ "${tmpfs}" == *"size=16m"* ]] || fail "${name}: tmpfs ${tmpfs}"
  ok "${name}: user=${user}, read_only, privileged=false, CapDrop=[ALL], no-new-privileges, NanoCpus=${cpu}, Memory=${mem}, PidsLimit=${pids}, mounts=${mounts} tmpfs=${tmpfs}"
}
check_container training-app "${TA}" 500000000 268435456 64
check_container lab-runner "${LR}" 1000000000 536870912 128

lr_mounts="$(docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' "${LR}")"
[[ "${lr_mounts}" != *"/data"* ]] || fail "lab-runner: смонтирован SQLite volume"
be_mounts="$(docker inspect -f '{{range .Mounts}}{{.Destination}} {{end}}' "${BE}")"
[[ "${be_mounts}" != *"/run/secrets"* ]] || fail "backend: смонтированы секреты лаборатории"
docker exec "${BE}" test ! -e /run/secrets/lab_credentials || fail "backend видит секрет лаборатории"
docker exec "${FE}" test ! -e /run/secrets/lab_credentials || fail "frontend видит секрет лаборатории"
ok "SQLite volume не смонтирован исполнителю; секрет лаборатории недоступен backend и frontend"

# --- 3. Сетевая изоляция: отрицательные проверки на локальных ресурсах --------------------------
FE_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"${APP_NET}\").IPAddress}}" "${FE}")"
TA_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"${LAB_NET}\").IPAddress}}" "${TA}")"
probe='
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    socket.create_connection((host, port), timeout=3).close()
    print("CONNECTED")
except OSError as exc:
    print("BLOCKED", type(exc).__name__)
'
r="$(pyexec "${LR}" "${FE_IP}" 8080 <<<"${probe}")"; [[ "${r}" == BLOCKED* ]] || fail "lab-runner → frontend ${FE_IP}:8080: ${r}"
r="$(pyexec "${LR}" backend 8000 <<<"${probe}")"; [[ "${r}" == BLOCKED* ]] || fail "lab-runner → backend: ${r}"
r="$(pyexec "${BE}" training-app 8080 <<<"${probe}")"; [[ "${r}" == BLOCKED* ]] || fail "backend → training-app (имя): ${r}"
r="$(pyexec "${BE}" "${TA_IP}" 8080 <<<"${probe}")"; [[ "${r}" == BLOCKED* ]] || fail "backend → training-app ${TA_IP}:8080: ${r}"
ok "lab-runner не достигает frontend/backend; backend не достигает training-app ни по имени, ни по IP"

routes='
import sys
v4 = [l.split() for l in open("/proc/net/route").read().splitlines()[1:]]
default4 = [r for r in v4 if r[1] == "00000000"]
try:
    v6 = open("/proc/net/ipv6_route").read().splitlines()
except FileNotFoundError:
    v6 = []
default6 = [l for l in v6 if l.split()[0] == "0" * 32 and l.split()[1] == "00" and l.split()[-1] != "lo"]
try:
    addrs6 = [l.split() for l in open("/proc/net/if_inet6").read().splitlines()]
except FileNotFoundError:
    addrs6 = []
global6 = [a for a in addrs6 if a[5] != "lo" and not a[0].startswith("fe80")]
print(len(default4), len(default6), len(global6))
'
for c in "${TA}" "${LR}"; do
  r="$(pyexec "${c}" <<<"${routes}")"
  [ "${r}" = "0 0 0" ] || fail "маршрут по умолчанию или глобальный IPv6 в контейнере лаборатории: ${r}"
done
ok "в контейнерах лаборатории нет маршрута по умолчанию (IPv4 и IPv6) и глобальных IPv6-адресов — внешний доступ невозможен"

# --- 4. Учебное приложение внутри лаборатории ----------------------------------------------------
web='
import urllib.request, urllib.error, sys
for path, expect in (("/", 200), ("/about", 200), ("/services", 200), ("/login", 200),
                     ("/account", 401), ("/account/profile", 401), ("/account/stats", 401)):
    try:
        code = urllib.request.urlopen("http://training-app:8080" + path, timeout=3).status
    except urllib.error.HTTPError as exc:
        code = exc.code
    if code != expect:
        print("MISMATCH", path, code); sys.exit(1)
print("OK")
'
[ "$(pyexec "${LR}" <<<"${web}")" = "OK" ] || fail "публичная/закрытая область training-app"
ok "внутри lab: публичные страницы 200, закрытая область без сессии 401"

# --- 5. Транспорт и сценарии (backend → сокет → lab-runner) -------------------------------------
sock_mode="$(docker exec "${LR}" stat -c '%a %u %g' /run/nulltrace-lab/runner.sock)"
lock_holder="$(docker exec "${LR}" python -c "import fcntl,os; fd=os.open('/run/nulltrace-lab/runner.lock', os.O_RDWR)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); print('FREE')
except OSError:
    print('HELD')")"
[ "${lock_holder}" = "HELD" ] || fail "блокировка экземпляра lab-runner не удерживается"
[ "${sock_mode}" = "660 10002 10010" ] || fail "права сокета: ${sock_mode}"
ok "сокет /run/nulltrace-lab/runner.sock: 0660, 10002:10010"
# C2: второй экземпляр исполнителя на том же volume не стартует и не трогает активный сокет.
second_rc=0
dc run --rm --no-deps -T lab-runner >"${WORKDIR}/second.log" 2>&1 </dev/null || second_rc=$?
[ "${second_rc}" -ne 0 ] || fail "второй экземпляр lab-runner запустился"
grep -q "another lab-runner instance holds the lock" "${WORKDIR}/second.log" || fail "второй экземпляр завершился не из-за блокировки"
docker exec "${LR}" python -c "import socket; s=socket.socket(socket.AF_UNIX); s.settimeout(2); s.connect('/run/nulltrace-lab/runner.sock'); s.sendall(b'{\"v\":1,\"op\":\"ping\"}\n'); assert b'\"ok\":true' in s.recv(4096)" || fail "сокет первого экземпляра перестал отвечать"
ok "второй экземпляр lab-runner отклонён блокировкой (код ${second_rc}); сокет первого экземпляра работает"

for sub in scenarios stop timeout orphan; do
  out="$(docker exec "${BE}" python -m nulltrace.lab.lab_check "${sub}")" || { echo "${out}" >&2; fail "lab_check ${sub}"; }
  printf '%s\n' "${out}" | sed 's/^/      /'
done
ok "сценарии BLACK_BOX/GRAY_BOX, идемпотентность, отказы, остановка, тайм-аут и recovery подтверждены"

# --- 6. Потеря связи и восстановление исполнителя -----------------------------------------------
log="${WORKDIR}/hold.log"
docker exec "${BE}" python -m nulltrace.lab.lab_check hold >"${log}" 2>&1 &
hold_pid=$!
for _ in $(seq 1 50); do grep -q '"SUBMITTED"' "${log}" && break; sleep 0.2; done
grep -q '"SUBMITTED"' "${log}" || { cat "${log}" >&2; fail "hold: задание не принято"; }
dc kill -s KILL lab-runner >/dev/null 2>&1            # аварийное завершение исполнителя
sleep 3
grep -q '"RESULT"' "${log}" && { cat "${log}" >&2; fail "ложное завершение при потере связи"; }
waiting="$(grep -c '"WAITING"' "${log}" || true)"
ok "исполнитель убит: backend продолжает ждать подтверждения (${waiting} циклов ожидания, результата нет)"
dc start lab-runner >/dev/null 2>&1
wait "${hold_pid}" || { cat "${log}" >&2; fail "hold завершился с ошибкой"; }
result="$(grep '"RESULT"' "${log}")"
[[ "${result}" == *'"outcome": "FAILED"'* && "${result}" == *'"AUDIT_INTERRUPTED"'* ]] || fail "после восстановления: ${result}"
ok "после перезапуска исполнителя задание подтверждено прерванным (AUDIT_INTERRUPTED); второго прогона нет"
active="$(docker exec -i "${BE}" python - <<'PY'
from nulltrace.lab.runner_client import RunnerClient, UnixSocketTransport
import time
for _ in range(50):
    try:
        print(RunnerClient(UnixSocketTransport()).ping()["active_audit_id"]); break
    except Exception:
        time.sleep(0.2)
PY
)"
[ "${active}" = "None" ] || fail "после восстановления активный прогон: ${active}"
ok "после восстановления активных прогонов нет"

# --- 7. Секреты не попадают в журналы и хранилища (C4) -------------------------------------------
# Значения читаются из локального файла и не печатаются; при нарушении выводится только описание.
SECRET_FILE="lab/.secrets/lab_credentials.json"
secret_check='
import json, os, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
needles = {"логин": data["username"].encode(), "пароль": data["password"].encode()}
target = sys.argv[2]
paths = []
if os.path.isdir(target):
    for root, _dirs, files in os.walk(target):
        paths.extend(os.path.join(root, f) for f in files)
else:
    paths.append(target)
hits = []
for path in paths:
    try:
        blob = open(path, "rb").read()
    except OSError:
        continue
    for name, value in needles.items():
        if value in blob:
            hits.append(f"{name} в {os.path.relpath(path, target) if os.path.isdir(target) else os.path.basename(path)}")
print("; ".join(hits) if hits else "CLEAN")
'
check_secret() {  # check_secret <описание> <файл|каталог>
  local verdict
  verdict="$(python3 -c "${secret_check}" "${SECRET_FILE}" "$2")"
  [ "${verdict}" = "CLEAN" ] || fail "секрет лаборатории найден: $1 (${verdict})"
}

dc logs --no-color >"${WORKDIR}/compose.log" 2>&1
check_secret "журналы всех контейнеров" "${WORKDIR}/compose.log"

mkdir -p "${WORKDIR}/data"
docker cp "${BE}:/data/." "${WORKDIR}/data/" >/dev/null
files="$(cd "${WORKDIR}/data" && ls -A | paste -sd, -)"
check_secret "каталог данных backend (SQLite и связанные файлы: ${files})" "${WORKDIR}/data"

mkdir -p "${WORKDIR}/sock"
sockdir="$(docker exec "${LR}" ls -A /run/nulltrace-lab | sort | paste -sd' ' -)"
[ "${sockdir}" = "runner.lock runner.sock" ] || fail "в volume сокета лишние файлы: ${sockdir}"
docker cp "${LR}:/run/nulltrace-lab/runner.lock" "${WORKDIR}/sock/runner.lock" >/dev/null
check_secret "volume сокета" "${WORKDIR}/sock"
ok "логин и пароль лаборатории не найдены в журналах всех контейнеров, в каталоге данных backend (${files}) и в volume сокета (runner.lock, runner.sock)"

echo "Проверка лаборатории: ПРОЙДЕНА"
