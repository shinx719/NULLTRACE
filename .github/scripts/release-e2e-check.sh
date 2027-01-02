#!/usr/bin/env bash
# T-020: релизный сквозной сценарий и проверка REQ-040 на полной лабораторной конфигурации (реальный ZAP).
#
# Предусловие: запущены compose.yaml + compose.lab.yaml (проект ${PROJECT:-nulltrace}), секреты лаборатории
# созданы generate-lab-secrets.sh. Все запросы — к собственному учебному стенду через nginx (127.0.0.1:8080).
#
#   1. §16: цель (имя содержит контрольный маркер) → BLACK_BOX → GRAY_BOX → сравнение; метрики сверяются
#      с эталоном (8/8/4/17, 12/11/9/28, общие 8 и 17, только в candidate 3 и 11, изменены 4,
#      Jaccard 0.727273 и 0.607143). Отчёты HTML, JSON, PDF по аудиту и сравнению.
#   2. §9/§15: перезапуск backend во время аудита → FAILED/AUDIT_INTERRUPTED, частичных результатов нет,
#      сессия и временные файлы ZAP очищены; затем новый BLACK_BOX и BLACK→BLACK (Jaccard 1, изменение 0);
#      прежние сводки и сравнение не изменились, отчёты формируются повторно с тем же содержимым.
#   3. §9 REQ-040: учебные логин и пароль, ключ API ZAP (secret_scan.py, значения не печатаются), маркеры
#      сырого HTTP (тело закрытой страницы `EMP-0001`, заголовок cookie `nt_lab_session=`) не найдены: SQLite
#      с -wal/-shm и весь volume данных, volume сокета, журналы всех контейнеров (backend, nginx, lab-runner,
#      ZAP, training-app), docker inspect, аргументы и окружение всех процессов всех контейнеров, отчёты
#      (HTML, JSON, PDF и извлечённый из PDF текст), временные файлы ZAP, дерево Git (HEAD).
#      Положительный контроль: контрольный маркер найден в SQLite и во всех отчётах (включая текст PDF);
#      маркеры сырого HTTP и учебные значения обнаруживаются в контрольном файле той же процедурой;
#      окружение и аргументы процессов читает proc-dump.sh (каждое чтение проверяется, живой нечитаемый процесс —
#      отказ), маркер найден в них в каждом контейнере.
#
# Извлечение текста PDF: ${PDF_TEXT_CMD:-uv run --project backend --frozen python .github/scripts/pdf_text.py}.
set -euo pipefail
shopt -s inherit_errexit

PROJECT="${PROJECT:-nulltrace}"
BASE="http://127.0.0.1:8080/api"
ORIGIN="http://127.0.0.1:8080"
SCAN="lab/scripts/secret_scan.py"
SECRET_FILE="lab/.secrets/lab_credentials.json"
ZAP_KEY_FILE="lab/.secrets/zap_api_key"
PDF_TEXT_CMD="${PDF_TEXT_CMD:-uv run --project backend --frozen python .github/scripts/pdf_text.py}"
RAW_MARKERS=("EMP-0001" "nt_lab_session=")

fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }
dc() { docker compose -p "${PROJECT}" -f compose.yaml -f compose.lab.yaml "$@"; }

W="$(mktemp -d)"
trap 'rm -rf "${W}"' EXIT
mkdir -p "${W}/reports" "${W}/pdftext" "${W}/data" "${W}/sock" "${W}/proc" "${W}/git"

python3 -I "${SCAN}" validate "${SECRET_FILE}" "${ZAP_KEY_FILE}" >/dev/null || fail "секреты лаборатории недоступны"
BE="$(dc ps -q backend)"; LR="$(dc ps -q lab-runner)"; ZP="$(dc ps -q zap)"
[ -n "${BE}" ] && [ -n "${LR}" ] && [ -n "${ZP}" ] || fail "лабораторная конфигурация не запущена"

# request METHOD PATH [JSON] → тело в ${W}/resp, код — stdout
request() {
  local args=(-sS -o "${W}/resp" -w '%{http_code}' -X "$1" -H "Origin: ${ORIGIN}")
  [ -n "${3:-}" ] && args+=(-H 'Content-Type: application/json' --data "$3")
  curl "${args[@]}" "${BASE}$2" || fail "curl $1 $2"
}
field() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d[sys.argv[2]] if d.get(sys.argv[2]) is not None else "")' "${W}/resp" "$1"; }
expect() {  # expect CODE METHOD PATH [JSON]
  local code; code="$(request "$2" "$3" "${4:-}")"
  [ "${code}" = "$1" ] || fail "$2 $3: HTTP ${code} (ожидается $1)"
}

audit_status() { expect 200 GET "/v1/audits/$1"; printf '%s %s' "$(field status)" "$(field error_code)"; }
start_audit() {  # start_audit MODE → id (аудит запущен)
  expect 201 POST /v1/audits "{\"target_id\":\"${TARGET}\",\"mode\":\"$1\"}"
  local id; id="$(field id)"
  expect 202 POST "/v1/audits/${id}/start"
  printf '%s' "${id}"
}
wait_final() {  # wait_final ID → "STATUS ERROR_CODE"
  local s=""
  for _ in $(seq 1 300); do
    s="$(audit_status "$1")"
    case "${s%% *}" in COMPLETED|FAILED|CANCELLED) printf '%s' "${s}"; return ;; esac
    sleep 1
  done
  fail "аудит $1 не завершился за 300 с (${s})"
}
run_audit() {  # run_audit MODE → id завершённого аудита
  local id s; id="$(start_audit "$1")"; s="$(wait_final "${id}")"
  [ "${s%% *}" = "COMPLETED" ] || fail "аудит $1: ${s}"
  printf '%s' "${id}"
}
audit_seconds() {  # длительность аудита по API (finished_at − started_at), с
  expect 200 GET "/v1/audits/$1"
  python3 -I -c 'import json,sys; from datetime import datetime as D; d=json.load(open(sys.argv[1])); f=lambda k: D.fromisoformat(d[k].replace("Z","+00:00")); print("%.1f" % (f("finished_at")-f("started_at")).total_seconds())' "${W}/resp"
}

check_summary() {  # check_summary ID OBS ENDPOINTS SUCCESS FINDINGS
  expect 200 GET "/v1/audits/$1/summary"
  python3 -I - "${W}/resp" "$2" "$3" "$4" "$5" <<'PY' || fail "сводка аудита не совпала с эталоном"
import json, sys
d = json.load(open(sys.argv[1]))
got = (d["http_observations"], d["unique_endpoints"], d["unique_endpoints_by_class"]["SUCCESS"], d["findings"])
want = tuple(int(x) for x in sys.argv[2:6])
print(f"      {d['mode']}: наблюдений {got[0]}, endpoints {got[1]}, 2xx {got[2]}, находок {got[3]}")
sys.exit(0 if got == want else 1)
PY
}
check_comparison() {  # check_comparison ID EP_COMMON EP_CAND EP_J F_COMMON F_CAND F_J CHANGED [REL]
  expect 200 GET "/v1/comparisons/$1"
  python3 -I - "${W}/resp" "${@:2}" <<'PY' || fail "метрики сравнения не совпали с эталоном"
import json, sys
d = json.load(open(sys.argv[1]))
a = sys.argv[2:]
e, f = d["endpoints"]["unique"], d["findings"]["findings"]
print(f"      endpoints: общие {e['common_count']}, только в candidate {e['candidate_only_count']}, "
      f"J {e['jaccard_similarity']}, изменение {e['relative_change']}; находки: общие {f['common_count']}, "
      f"только в candidate {f['candidate_only_count']}, J {f['jaccard_similarity']}, "
      f"изменение {f['relative_change']}; изменены {d['findings']['common_changed']}")
okk = (e["common_count"] == int(a[0]) and e["candidate_only_count"] == int(a[1])
       and abs(e["jaccard_similarity"] - float(a[2])) < 5e-7 and f["common_count"] == int(a[3])
       and f["candidate_only_count"] == int(a[4]) and abs(f["jaccard_similarity"] - float(a[5])) < 5e-7
       and d["findings"]["common_changed"] == int(a[6]))
if len(a) > 7:
    okk = okk and e["relative_change"] == float(a[7]) and f["relative_change"] == float(a[7])
sys.exit(0 if okk else 1)
PY
}
save_reports() {  # save_reports KIND ID PREFIX
  local f code
  for f in html json pdf; do
    code="$(curl -sS -o "${W}/reports/$3.$f" -w '%{http_code}' "${BASE}/v1/$1/$2/report?format=$f")"
    [ "${code}" = "200" ] || fail "отчёт $1 $f: HTTP ${code}"
  done
}
report_body() {  # нормализованный JSON-отчёт без generated_at
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d.pop("generated_at",None); print(json.dumps(d,sort_keys=True))' "$1"
}
zap_raw_files() {  # число файлов во временных каталогах ZAP с учебными значениями или маркерами сырого HTTP
  local n
  n="$( { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["username"]); print(d["password"])' "${SECRET_FILE}"
          printf '%s\n' "${RAW_MARKERS[@]}"; } \
        | docker exec -i "${ZP}" sh -c 'grep -rlF -f - /home/zap /tmp 2>/dev/null | wc -l' | tr -d ' ')" || n=""
  [[ "${n}" =~ ^[0-9]+$ ]] || fail "проверка временных файлов ZAP невозможна (закрытый отказ)"
  printf '%s' "${n}"
}
zap_session() {  # "сообщений находок очередь" в сессии ZAP (запрос из lab-runner, ключ из секрета)
  docker exec -i "${LR}" python - <<'PY'
import json, urllib.request
key = open("/run/secrets/zap_api_key").read().strip()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
def n(path, field):
    req = urllib.request.Request("http://zap:8090/JSON/" + path + "/", headers={"X-ZAP-API-Key": key})
    return int(json.loads(opener.open(req, timeout=5).read())[field])
print(n("core/view/numberOfMessages", "numberOfMessages"), n("core/view/numberOfAlerts", "numberOfAlerts"),
      n("pscan/view/recordsToScan", "recordsToScan"))
PY
}
wait_zap_clean() {
  local s=""
  for _ in $(seq 1 60); do s="$(zap_session 2>/dev/null || true)"; [ "${s}" = "0 0 0" ] && return; sleep 1; done
  fail "сессия ZAP не очищена после $1 (${s})"
}
wait_healthy() {
  for _ in $(seq 1 120); do
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$1")" = healthy ] && return
    sleep 1
  done
  fail "контейнер не стал healthy"
}

# --- 1. Эталонный сценарий (§16) --------------------------------------------------------------------
CTRL="NTRELCTRL$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
expect 201 POST /v1/targets "{\"name\":\"Релизная проверка ${CTRL}\",\"lab_profile_id\":\"training-lab-v1\"}"
TARGET="$(field id)"
BLACK="$(run_audit BLACK_BOX)"
check_summary "${BLACK}" 8 8 4 17
GRAY="$(run_audit GRAY_BOX)"
check_summary "${GRAY}" 12 11 9 28
echo "      длительность реальных аудитов (по API): BLACK_BOX $(audit_seconds "${BLACK}") с, GRAY_BOX $(audit_seconds "${GRAY}") с"
expect 201 POST /v1/comparisons "{\"baseline_audit_id\":\"${BLACK}\",\"candidate_audit_id\":\"${GRAY}\"}"
CMP="$(field id)"
check_comparison "${CMP}" 8 3 0.727273 17 11 0.607143 4
save_reports audits "${GRAY}" audit-gray
save_reports comparisons "${CMP}" comparison
ok "§16: BLACK_BOX 8/8/4/17, GRAY_BOX 12/11/9/28, BLACK→GRAY совпало с эталоном; отчёты HTML/JSON/PDF получены"
for k in "audits ${BLACK}" "audits ${GRAY}" "comparisons ${CMP}"; do
  set -- ${k}
  expect 200 GET "/v1/$1/$2$([ "$1" = audits ] && echo /summary)"
  cp "${W}/resp" "${W}/before-$2.json"
done

# --- 2. Перезапуск backend во время аудита (§9, §15) ---------------------------------------------------
INT="$(start_audit GRAY_BOX)"
for _ in $(seq 1 60); do [ "$(audit_status "${INT}")" = "RUNNING " ] && break; sleep 0.5; done
[ "$(audit_status "${INT}")" = "RUNNING " ] || fail "аудит не перешёл в RUNNING"
sleep 2
dc restart backend >/dev/null 2>&1
wait_healthy "${BE}"
s="$(wait_final "${INT}")"
[ "${s}" = "FAILED AUDIT_INTERRUPTED" ] || fail "после перезапуска backend: ${s} (ожидается FAILED AUDIT_INTERRUPTED)"
code="$(request GET "/v1/audits/${INT}/summary")"
[ "${code}" = "409" ] || fail "у прерванного аудита есть результаты (HTTP ${code})"
code="$(request GET "/v1/audits/${INT}/findings")"
[ "${code}" = "409" ] || fail "у прерванного аудита есть находки (HTTP ${code})"
wait_zap_clean "перезапуска backend"
[ "$(zap_raw_files)" = "0" ] || fail "после перезапуска backend во временных файлах ZAP остались данные прогона"
ok "перезапуск backend во время аудита: FAILED/AUDIT_INTERRUPTED, результатов нет (409), сессия ZAP пуста, временных данных прогона в ZAP нет"

BLACK2="$(run_audit BLACK_BOX)"
check_summary "${BLACK2}" 8 8 4 17
expect 201 POST /v1/comparisons "{\"baseline_audit_id\":\"${BLACK}\",\"candidate_audit_id\":\"${BLACK2}\"}"
check_comparison "$(field id)" 8 0 1 17 0 1 0 0
for k in "audits ${BLACK}" "audits ${GRAY}" "comparisons ${CMP}"; do
  set -- ${k}
  expect 200 GET "/v1/$1/$2$([ "$1" = audits ] && echo /summary)"
  cmp -s "${W}/resp" "${W}/before-$2.json" || fail "после перезапуска изменились данные $1 $2"
done
cp "${W}/reports/audit-gray.json" "${W}/gray-before.json"; cp "${W}/reports/comparison.json" "${W}/cmp-before.json"
save_reports audits "${GRAY}" audit-gray
save_reports comparisons "${CMP}" comparison
[ "$(report_body "${W}/gray-before.json")" = "$(report_body "${W}/reports/audit-gray.json")" ] || fail "отчёт аудита после перезапуска отличается"
[ "$(report_body "${W}/cmp-before.json")" = "$(report_body "${W}/reports/comparison.json")" ] || fail "отчёт сравнения после перезапуска отличается"
rm -f "${W}/gray-before.json" "${W}/cmp-before.json" "${W}"/before-*.json "${W}/resp"
ok "после перезапуска: новый запуск разрешён, BLACK→BLACK J=1 и изменение 0; сводки и сравнение не изменились; отчёты сформированы повторно с тем же содержимым"

# --- 3. REQ-040: поиск по всем поверхностям ---------------------------------------------------------
# Сначала проверяется сама процедура (положительный контроль на контрольном файле).
raw_hits() {  # raw_hits PATH → число файлов с маркерами сырого HTTP
  printf '%s\n' "${RAW_MARKERS[@]}" | { grep -rlaF -f - "$1" 2>/dev/null || true; } | wc -l | tr -d ' '
}
check_surface() {  # check_surface ОПИСАНИЕ ПУТЬ [МИН_ФАЙЛОВ] [no-raw]
  local rc=0 verdict
  verdict="$(python3 -I "${SCAN}" scan --target "$2" --min-files "${3:-1}" "${SECRET_FILE}" "${ZAP_KEY_FILE}")" || rc=$?
  case "${rc}" in 0) ;; 1) fail "учебные значения найдены: $1 (${verdict})" ;; *) fail "проверка невозможна: $1" ;; esac
  [ "${4:-}" = no-raw ] || [ "$(raw_hits "$2")" = "0" ] || fail "маркеры сырого HTTP найдены: $1"
  SURFACES+=("$1")
}
SURFACES=()
mkdir -p "${W}/control"
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); open(sys.argv[2],"w").write("x"+d["password"]+"x\n")' "${SECRET_FILE}" "${W}/control/creds"
rc=0; python3 -I "${SCAN}" scan --target "${W}/control" "${SECRET_FILE}" "${ZAP_KEY_FILE}" >/dev/null || rc=$?
[ "${rc}" = "1" ] || fail "положительный контроль: учебный пароль в контрольном файле не обнаружен (код ${rc})"
rm -f "${W}/control/creds"
for m in "${RAW_MARKERS[@]}"; do
  printf 'GET /account HTTP/1.1\r\n...%s...\r\n' "${m}" >"${W}/control/raw"
  [ "$(raw_hits "${W}/control")" = "1" ] || fail "положительный контроль: маркер сырого HTTP не обнаружен"
done
rm -rf "${W}/control"

# Отчёты: текст PDF извлекается; контрольный маркер обязан найтись во всех форматах.
${PDF_TEXT_CMD} "${W}/pdftext" "${W}/reports/audit-gray.pdf" "${W}/reports/comparison.pdf" >/dev/null \
  || fail "извлечение текста PDF не удалось"
for f in audit-gray.html audit-gray.json comparison.html comparison.json; do
  grep -qF "${CTRL}" "${W}/reports/${f}" || fail "положительный контроль: маркер не найден в ${f}"
done
for f in audit-gray.pdf.txt comparison.pdf.txt; do
  tr -d '\n' <"${W}/pdftext/${f}" | grep -qF "${CTRL}" || fail "положительный контроль: маркер не найден в тексте ${f}"
done
check_surface "отчёты HTML, JSON, PDF" "${W}/reports" 6
check_surface "текст PDF" "${W}/pdftext" 2

# SQLite (с -wal/-shm, пока backend работает) и весь volume данных.
docker cp "${BE}:/data/." "${W}/data/" >/dev/null
[ -f "${W}/data/nulltrace.db" ] || fail "файл SQLite не скопирован"
grep -qaF "${CTRL}" "${W}/data/nulltrace.db" "${W}/data/nulltrace.db-wal" 2>/dev/null \
  || fail "положительный контроль: маркер не найден в SQLite (db/wal)"
check_surface "volume данных (файлов: $(find "${W}/data" -type f | wc -l | tr -d " "))" "${W}/data"
docker cp "${LR}:/run/nulltrace-lab/." "${W}/sock/" >/dev/null 2>&1 || true
rm -f "${W}/sock/runner.sock"
check_surface "volume сокета" "${W}/sock"

dc logs --no-color >"${W}/compose.log" 2>&1
for svc in backend frontend lab-runner zap training-app; do
  grep -q "^${svc}-1 \| ${svc}-1  *|" "${W}/compose.log" || grep -q "${svc}" "${W}/compose.log" || fail "нет журнала ${svc}"
done
check_surface "журналы всех контейнеров" "${W}/compose.log"

mapfile -t CIDS < <(dc ps -aq)
docker inspect "${CIDS[@]}" >"${W}/inspect.json"
check_surface "docker inspect" "${W}/inspect.json"

# Процессы: чтение проверено на синтетических гонках; маркер передаётся в окружении и аргументах самого чтения.
bash .github/scripts/proc-dump-selftest.sh || fail "самопроверка чтения процессов не пройдена"
PROC_DUMP="$(cat .github/scripts/proc-dump.sh)"
for c in $(dc ps -q); do
  name="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "${c}")"
  docker exec -e "NULLTRACE_PROC_CONTROL=${CTRL}-env" "${c}" sh -c "${PROC_DUMP}" sh /proc "${CTRL}-arg" \
    >"${W}/proc/${name}.txt" || fail "процессы ${name} прочитаны не полностью"
  [ -s "${W}/proc/${name}.txt" ] || fail "процессы ${name}: пусто"
  tail -n 1 "${W}/proc/${name}.txt" | grep -q '^NULLTRACE-PROC-END ' || fail "процессы ${name}: вывод оборван"
  for m in "${CTRL}-env" "${CTRL}-arg"; do
    grep -qaF -- "${m}" "${W}/proc/${name}.txt" || fail "положительный контроль: маркер не найден в процессах ${name}"
  done
done
check_surface "аргументы и окружение процессов" "${W}/proc" 5

[ "$(zap_raw_files)" = "0" ] || fail "учебные значения или маркеры сырого HTTP во временных файлах ZAP"
SURFACES+=("временные файлы ZAP")

git -c safe.directory="$(pwd)" archive HEAD | tar -x -C "${W}/git"
# Исходный код учебного приложения и тесты содержат синтетическое содержимое страниц (EMP-0001) и имя cookie
# намеренно; для Git проверяются сгенерированные для прогона учебные значения и ключ ZAP.
check_surface "дерево Git (HEAD, учебные значения и ключ ZAP)" "${W}/git" 1 no-raw

ok "REQ-040: учебные учётные данные, ключ API ZAP и маркеры сырого HTTP не найдены (${#SURFACES[@]} поверхностей): $(IFS=';'; echo "${SURFACES[*]}")"
ok "положительный контроль: маркер найден в SQLite, HTML, JSON и тексте PDF; учебный пароль и маркеры сырого HTTP обнаруживаются процедурой"
echo "Релизный сценарий и REQ-040: ПРОЙДЕНО"
