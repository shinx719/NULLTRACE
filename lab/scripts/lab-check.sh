#!/usr/bin/env bash
# Проверка NULLTRACE Training Lab (T-014, T-015): изоляция, hardening, ресурсы, транспорт, сценарии,
# пассивный анализ ZAP (D-019), реальные аудиты через API, остановка, тайм-аут, потеря связи,
# восстановление и отсутствие секретов (учётные данные, ключ API ZAP) в журналах и хранилищах.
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
ZP="$(cid zap)"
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
[ "$(nets "${ZP}")" = "${LAB_NET} " ] || fail "zap: сети '$(nets "${ZP}")'"
for c in "${TA}" "${LR}" "${ZP}"; do
  [ "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "${c}")" = "{}" ] || fail "у контейнера лаборатории есть опубликованные порты"
done
[ "$(docker network inspect -f '{{.Internal}}' "${LAB_NET}")" = "true" ] || fail "сеть lab не internal"
ipv6="$(docker network inspect -f '{{.EnableIPv6}}' "${LAB_NET}")"
ok "сети: training-app, lab-runner и zap только в ${LAB_NET} (internal=true, IPv6=${ipv6}); backend/frontend не в lab; портов на хосте нет"

# --- 2. Hardening, ресурсы, монтирования ---------------------------------------------------------
check_container() {  # name cid nanocpus memory pids [tmpfs-size]
  local name="$1" c="$2" fmt out
  fmt='{{.Config.User}}|{{.HostConfig.ReadonlyRootfs}}|{{.HostConfig.Privileged}}|{{.HostConfig.CapDrop}}|{{.HostConfig.SecurityOpt}}|{{.HostConfig.NanoCpus}}|{{.HostConfig.Memory}}|{{.HostConfig.PidsLimit}}|{{range .Mounts}}{{.Type}}:{{.Destination}};{{end}}|{{json .HostConfig.Tmpfs}}'
  out="$(docker inspect -f "${fmt}" "${c}")"
  IFS='|' read -r user ro priv cap secopt cpu mem pids mounts tmpfs <<<"${out}"
  [ -n "${user}" ] && [ "${user}" != "0" ] && [ "${user}" != "root" ] || fail "${name}: пользователь '${user}'"
  [ "${ro}" = "true" ] && [ "${priv}" = "false" ] && [ "${cap}" = "[ALL]" ] || fail "${name}: ro=${ro} priv=${priv} cap=${cap}"
  [[ "${secopt}" == *"no-new-privileges:true"* ]] || fail "${name}: ${secopt}"
  [ "${cpu}" = "$3" ] && [ "${mem}" = "$4" ] && [ "${pids}" = "$5" ] || fail "${name}: ресурсы cpu=${cpu} mem=${mem} pids=${pids}"
  [[ "${mounts}" != *docker.sock* ]] || fail "${name}: смонтирован Docker socket"
  [[ "${tmpfs}" == *"size=${6:-16m}"* ]] || fail "${name}: tmpfs ${tmpfs}"
  ok "${name}: user=${user}, read_only, privileged=false, CapDrop=[ALL], no-new-privileges, NanoCpus=${cpu}, Memory=${mem}, PidsLimit=${pids}, mounts=${mounts} tmpfs=${tmpfs}"
}
check_container training-app "${TA}" 500000000 268435456 64
check_container lab-runner "${LR}" 1000000000 536870912 128
check_container zap "${ZP}" 2000000000 2147483648 256 256m
[ "$(docker exec "${ZP}" id -u)" = "1000" ] || fail "zap: процесс не от uid 1000"
docker exec "${ZP}" test ! -e /run/secrets/lab_credentials || fail "zap видит учебные учётные данные"
for c in "${BE}" "${FE}" "${TA}"; do
  docker exec "${c}" test ! -e /run/secrets/zap_api_key || fail "ключ API ZAP доступен вне ZAP и lab-runner"
done
ok "zap: uid 1000; ключ API ZAP — только zap и lab-runner; учебные учётные данные zap недоступны"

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
r="$(pyexec "${BE}" zap 8090 <<<"${probe}")"; [[ "${r}" == BLOCKED* ]] || fail "backend → zap: ${r}"
BE_IP="$(docker inspect -f "{{(index .NetworkSettings.Networks \"${APP_NET}\").IPAddress}}" "${BE}")"
for dst in "${FE_IP}:8080" "${BE_IP}:8000"; do
  # В образе ZAP нет Python: проверка curl (код выхода ≠ 0 — соединение не установлено).
  if docker exec "${ZP}" curl --silent --max-time 3 --output /dev/null "http://${dst}/"; then
    fail "zap → ${dst}: соединение установлено"
  fi
done
ok "lab-runner и zap не достигают frontend/backend; backend не достигает training-app и zap"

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
# ZAP: таблицы маршрутизации читаются без Python (callhome остаётся, но выхода наружу нет).
zr="$(docker exec "${ZP}" sh -c "awk 'NR>1 && \$2==\"00000000\"' /proc/net/route | wc -l; awk '\$1==\"00000000000000000000000000000000\" && \$2==\"00\" && \$10!=\"lo\"' /proc/net/ipv6_route 2>/dev/null | wc -l; awk '\$6!=\"lo\" && \$1 !~ /^fe80/' /proc/net/if_inet6 2>/dev/null | wc -l" | tr '\n' ' ')"
[ "${zr}" = "0 0 0 " ] || fail "zap: маршрут по умолчанию или глобальный IPv6: ${zr}"
ok "в контейнерах лаборатории (включая zap) нет маршрута по умолчанию (IPv4 и IPv6) и глобальных IPv6-адресов — внешний доступ невозможен"

# --- 3a. ZAP: версии, состав, недоступность активного анализа и обхода (D-019) -------------------
# Запросы к API — из lab-runner (ключ читается из его файла секрета и не печатается).
zapcheck='
import json, urllib.request, urllib.error
key = open("/run/secrets/zap_api_key").read().strip()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def get(path, with_key=True):
    req = urllib.request.Request("http://zap:8090/JSON/" + path + "/")
    if with_key:
        req.add_header("X-ZAP-API-Key", key)
    try:
        with opener.open(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")
    except OSError as e:
        return 0, {"error": type(e).__name__}
out = {}
out["version"] = get("core/view/version")[1].get("version")
addons = get("autoupdate/view/installedAddons")[1].get("installedAddons", [])
out["addons"] = sorted(a["id"] + "@" + a["version"] for a in addons)
out["passive_rules"] = len(get("pscan/view/scanners")[1].get("scanners", []))
out["ascan_rules"] = len(get("ascan/view/scanners")[1].get("scanners", [None]))
for path in ("spider/view/scans", "ajaxSpider/view/status",
             "fuzz/view/fuzzers", "automation/view/planProgress", "script/view/listScripts"):
    out[path.split("/")[0]] = get(path)[1].get("code", "AVAILABLE")
status, body = get("core/view/version", with_key=False)
out["no_key"] = "REJECTED" if status != 200 or "version" not in body else "ACCEPTED"
print(json.dumps(out, sort_keys=True))
'
zj="$(pyexec "${LR}" <<<"${zapcheck}")"
expect_zap='{"addons": ["callhome@0.23.0", "commonlib@1.45.0", "database@0.9.0", "network@0.33.0", "pscan@0.6.0", "pscanrules@79.0.0"], "ajaxSpider": "no_implementor", "ascan_rules": 0, "automation": "no_implementor", "fuzz": "no_implementor", "no_key": "REJECTED", "passive_rules": 56, "script": "no_implementor", "spider": "no_implementor", "version": "2.17.1"}'
[ "${zj}" = "${expect_zap}" ] || fail "zap: состав или доступные компоненты: ${zj}"
ok "zap: ZAP 2.17.1, 6 дополнений (pscan 0.6.0, pscanrules 79.0.0), 56 пассивных правил; правил активного анализа 0 (механизм ascan входит в ядро ZAP); spider/ajaxSpider/fuzz/automation/script недоступны; запрос без ключа отклонён"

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

lab_check() {
  local out
  out="$(docker exec "${BE}" python -m nulltrace.lab.lab_check "$1")" || { echo "${out}" >&2; fail "lab_check $1"; }
  printf '%s\n' "${out}" | sed 's/^/      /'
}
zap_session='
import json, urllib.request
key = open("/run/secrets/zap_api_key").read().strip()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def n(path, field):
    req = urllib.request.Request("http://zap:8090/JSON/" + path + "/", headers={"X-ZAP-API-Key": key})
    return int(json.loads(opener.open(req, timeout=5).read())[field])
print(n("core/view/numberOfMessages", "numberOfMessages"), n("core/view/numberOfAlerts", "numberOfAlerts"),
      n("pscan/view/recordsToScan", "recordsToScan"))
'
zap_clean() { [ "$(pyexec "${LR}" <<<"${zap_session}")" = "0 0 0" ] || fail "сессия ZAP не очищена после $1"; }

# E4 (ревью PR #7): остаточные сырые HTTP-данные во временных файлах ZAP (/home/zap — tmpfs, /tmp).
# Маркеры — вымышленные данные лаборатории: учебные логин и пароль (тело POST /login) и синтетический
# идентификатор сотрудника из закрытой страницы (тело ответа). Маркеры передаются в ZAP через stdin
# и нигде не печатаются; в отчёт попадает только число файлов (без имён и содержимого).
zap_raw_files() {
  local n
  n="$( { python3 -I -c 'import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
print(d["username"]); print(d["password"])' lab/.secrets/lab_credentials.json; echo "EMP-0001"; } \
    | docker exec -i "${ZP}" sh -c 'grep -rlF -f - /home/zap /tmp 2>/dev/null | wc -l' | tr -d ' ')" \
    || fail "проверка временных файлов ZAP невозможна (закрытый отказ)"
  [[ "${n}" =~ ^[0-9]+$ ]] || fail "проверка временных файлов ZAP невозможна (закрытый отказ)"
  printf '%s' "${n}"
}
zap_no_raw() {
  local n; n="$(zap_raw_files)"
  [ "${n}" = "0" ] || fail "после $1: сырые HTTP-данные прогона остались во временных файлах ZAP (файлов: ${n})"
}

lab_check ready
for sub in scenarios stop timeout orphan; do
  lab_check "${sub}"
  zap_clean "${sub}"
  zap_no_raw "${sub}"
done
ok "сценарии BLACK_BOX/GRAY_BOX с наблюдениями ZAP, идемпотентность, отказы, остановка, тайм-аут и recovery подтверждены; после каждого прогона сессия ZAP пуста (сообщений 0, находок 0, очередь 0), маркеров сырых HTTP-данных во временных файлах ZAP нет"

# --- 5a. Реальные аудиты через API backend; замер ресурсов (T-015) ------------------------------
stats="${WORKDIR}/stats.log"
( while :; do docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}} {{.PIDs}}' "${ZP}" "${LR}" "${TA}" >>"${stats}" 2>/dev/null; done ) &
sampler=$!
lab_check audits
kill "${sampler}" 2>/dev/null || true; wait "${sampler}" 2>/dev/null || true
zap_clean "аудитов через API"
zap_no_raw "аудитов через API"
peak() {  # peak <container-id>: максимальные CPU % и память по выборкам docker stats
  local name; name="$(docker inspect -f '{{.Name}}' "$1")"; name="${name#/}"
  awk -v n="${name}" '$1==n { c=$2; sub("%","",c); if (c+0>cmax) cmax=c+0;
    m=$3; v=m+0; if (m ~ /GiB/) v*=1024; else if (m ~ /KiB/) v/=1024; if (v>mmax) mmax=v;
    if ($NF+0>pmax) pmax=$NF+0; k++ }
    END { printf "CPU≤%.1f%% память≤%.0f МиБ PID≤%d (выборок %d)", cmax, mmax, pmax, k }' "${stats}"
}
ok "ресурсы при аудитах BLACK_BOX+GRAY_BOX+BLACK_BOX: zap $(peak "${ZP}"); lab-runner $(peak "${LR}"); training-app $(peak "${TA}")"

# --- 5b. E4: положительный контроль и очистка временных файлов ZAP после успешного прогона --------
# Прогон GRAY_BOX приостанавливается (docker pause lab-runner) после входа и открытия закрытой страницы:
# маркеры обязаны найтись во временных файлах ZAP — иначе проверка не доказывает отсутствие данных.
# ZAP записывает сессию в файлы HSQLDB с задержкой, поэтому поиск повторяется, пока lab-runner
# приостановлен (очистка в это время невозможна), до 20 с. После завершения прогона и подтверждённой
# очистки маркеров нет.
log="${WORKDIR}/raw.log"
docker exec "${BE}" python -m nulltrace.lab.lab_check hold >"${log}" 2>&1 &
raw_pid=$!
msgs=0
for _ in $(seq 1 100); do
  msgs="$(pyexec "${LR}" <<<"${zap_session}" 2>/dev/null | cut -d' ' -f1)" || msgs=0
  [ "${msgs:-0}" -ge 7 ] && break
  sleep 0.1
done
docker pause "${LR}" >/dev/null
mid=0
for attempt in $(seq 1 20); do
  mid="$(zap_raw_files)" || { docker unpause "${LR}" >/dev/null; exit 1; }
  [ "${mid}" -ge 1 ] && break
  sleep 1
done
docker unpause "${LR}" >/dev/null
wait "${raw_pid}" || { cat "${log}" >&2; fail "положительный контроль: прогон завершился с ошибкой"; }
grep '"RESULT"' "${log}" | grep -q '"outcome": "COMPLETED"' || { cat "${log}" >&2; fail "положительный контроль: прогон не COMPLETED"; }
[ "${mid}" -ge 1 ] || fail "положительный контроль: маркеры не найдены во время прогона (сообщений в сессии: ${msgs}, попыток: ${attempt}) — проверка не доказательна"
zap_clean "успешного прогона"
zap_no_raw "успешного прогона"
ok "временные файлы ZAP: во время прогона маркеры найдены (файлов: ${mid}, сообщений в сессии: ${msgs}, попытка ${attempt}; положительный контроль), после успешного прогона — 0; отмена и тайм-аут — 0 (раздел 5)"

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
# Перезапуск lab-runner сам по себе не подтверждает, что ZAP свободен: новый экземпляр готов только
# после проверки версии и очистки сессии ZAP.
lab_check ready
zap_clean "перезапуска lab-runner"
zap_no_raw "аварийного завершения lab-runner"
ok "новый экземпляр lab-runner готов только после подтверждённой очистки сессии ZAP; маркеров сырых HTTP-данных прерванного прогона во временных файлах ZAP нет"

# --- 6a. Потеря ZAP во время прогона (E1): слот занят до подтверждённой очистки ZAP ---------------
# Пока ZAP недоступен, остановка и очистка не подтверждены: lab-runner держит задание в
# RUNNING/STOPPING, backend не получает итог и не освобождает слот. Итог (не COMPLETED) — только после
# возврата ZAP и подтверждённой очистки.
log="${WORKDIR}/zaploss.log"
docker exec "${BE}" python -m nulltrace.lab.lab_check analysis_loss >"${log}" 2>&1 &
loss_pid=$!
for _ in $(seq 1 50); do grep -q '"SUBMITTED"' "${log}" && break; sleep 0.2; done
grep -q '"SUBMITTED"' "${log}" || { cat "${log}" >&2; fail "analysis_loss: задание не принято"; }
dc kill -s KILL zap >/dev/null 2>&1
sleep 45  # дольше тайм-аута подтверждения очистки в lab-runner (30 с)
grep -q '"RESULT"' "${log}" && { cat "${log}" >&2; fail "итог получен без подтверждённой очистки ZAP"; }
grep -q '"HELD"' "${log}" || { cat "${log}" >&2; fail "analysis_loss: удержание слота не подтверждено"; }
held="$(grep -c '"HELD"' "${log}" || true)"
ok "ZAP аварийно завершён во время прогона: итога нет, задание у lab-runner не конечно, слот занят, движок не готов (${held} проверок за 45 с)"
dc start zap >/dev/null 2>&1
for _ in $(seq 1 90); do [ "$(docker inspect -f '{{.State.Health.Status}}' "${ZP}")" = healthy ] && break; sleep 2; done
wait "${loss_pid}" || { cat "${log}" >&2; fail "analysis_loss завершился с ошибкой"; }
result="$(grep '"RESULT"' "${log}")"
[[ "${result}" == *'"outcome": "FAILED"'* ]] || fail "после потери ZAP: ${result}"
loss_code="$(sed -n 's/.*"error_code": "\([A-Z_]*\)".*/\1/p' <<<"${result}")"
lab_check ready
zap_clean "восстановления ZAP"
zap_no_raw "потери ZAP"
ok "после возврата ZAP очистка подтверждена: итог FAILED/${loss_code} (не COMPLETED), слот освобождён, сессия пуста, маркеров во временных файлах ZAP нет; запуск снова разрешён"

# --- 7. Секреты не попадают в журналы и хранилища (C4, D3) ---------------------------------------
# Значения читаются из локального файла и не печатаются. Закрытый отказ: отсутствующий или
# некорректный секрет, нечитаемый файл или непроверяемый объект — провал проверки. В отчёт попадают
# только количества, без имён файлов (имя файла может содержать чувствительное значение).
SECRET_FILE="lab/.secrets/lab_credentials.json"
ZAP_KEY_FILE="lab/.secrets/zap_api_key"
SCAN="$(dirname "$0")/secret_scan.py"
python3 -I "${SCAN}" validate "${SECRET_FILE}" "${ZAP_KEY_FILE}" >/dev/null || fail "секреты лаборатории недоступны или некорректны"
check_secret() {  # check_secret <описание> <файл|каталог> [минимум файлов]
  local verdict rc=0
  verdict="$(python3 -I "${SCAN}" scan --target "$2" --min-files "${3:-1}" "${SECRET_FILE}" "${ZAP_KEY_FILE}")" || rc=$?
  case "${rc}" in
    0) ;;
    1) fail "секрет лаборатории найден: $1 (${verdict})" ;;
    *) fail "проверка невозможна: $1 (закрытый отказ)" ;;
  esac
  printf '%s' "${verdict#CLEAN: проверено файлов: }"
}

dc logs --no-color >"${WORKDIR}/compose.log" 2>&1
check_secret "журналы всех контейнеров" "${WORKDIR}/compose.log" >/dev/null

mkdir -p "${WORKDIR}/data"
docker cp "${BE}:/data/." "${WORKDIR}/data/" >/dev/null
ndata="$(check_secret "каталог данных backend" "${WORKDIR}/data" 1)"

mkdir -p "${WORKDIR}/sock"
nsock="$(docker exec "${LR}" sh -c 'ls -A /run/nulltrace-lab | wc -l' | tr -d ' ')"
docker exec "${LR}" test -f /run/nulltrace-lab/runner.lock -a -S /run/nulltrace-lab/runner.sock \
  && [ "${nsock}" = "2" ] || fail "volume сокета: ожидались только runner.lock и runner.sock (объектов: ${nsock})"
docker cp "${LR}:/run/nulltrace-lab/runner.lock" "${WORKDIR}/sock/runner.lock" >/dev/null
check_secret "volume сокета" "${WORKDIR}/sock" 1 >/dev/null

# Ключ API ZAP не передаётся аргументами процесса и переменными окружения (docker inspect).
docker inspect $(dc ps -q) >"${WORKDIR}/inspect.json"
check_secret "docker inspect всех контейнеров" "${WORKDIR}/inspect.json" >/dev/null
docker exec "${ZP}" sh -c 'cat /proc/[0-9]*/cmdline 2>/dev/null | tr "\0" " "' >"${WORKDIR}/zap-cmdline.txt"
check_secret "аргументы процессов zap" "${WORKDIR}/zap-cmdline.txt" >/dev/null
# Ключ допустим только в конфигурации ZAP внутри tmpfs /home/zap (не долговременное хранилище).
zkeyfiles="$(docker exec "${ZP}" sh -c 'grep -rlF -f /run/secrets/zap_api_key /home/zap /tmp 2>/dev/null || true')"
while IFS= read -r f; do
  [ -z "${f}" ] && continue
  case "${f}" in /home/zap/.ZAP/nulltrace-api.conf|/home/zap/.ZAP/config.xml) ;; *) fail "ключ API ZAP в неожиданном файле tmpfs" ;; esac
done <<<"${zkeyfiles}"
docker inspect -f '{{json .HostConfig.Tmpfs}}' "${ZP}" | grep -q '"/home/zap"' || fail "zap: /home/zap не tmpfs"
ok "логин, пароль и ключ API ZAP не найдены: журналы всех контейнеров (в т. ч. ZAP — запуск, анализ, аварийная остановка, повторный запуск), docker inspect, аргументы процессов ZAP, каталог данных backend (файлов: ${ndata}), volume сокета; ключ ZAP — только в конфигурации ZAP в tmpfs (файлов с ключом: $(printf '%s' "${zkeyfiles}" | grep -c . || true))"

echo "Проверка лаборатории: ПРОЙДЕНА"
