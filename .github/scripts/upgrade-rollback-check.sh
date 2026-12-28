#!/usr/bin/env bash
# Обновление v0.1.0 → v0.2.0 и откат на ОТДЕЛЬНОЙ копии данных (T-032; D-025 п. 10, архитектура v0.2.0 §12).
#   bash .github/scripts/upgrade-rollback-check.sh КОПИЯ_v0.1.0.db КОПИЯ_С_ДАННЫМИ_v0.2.0.db
# Условия: образы v0.1.0 (nulltrace-*:dev, включая лабораторию) собраны; образы v0.2.0 — теги NEW_BACKEND и
# NEW_FRONTEND; код v0.1.0 — тег Git или OLD_SRC (файл
# `git archive v0.1.0`, если Git на хосте Docker недоступен). Ничего не собирается и не загружается.
#
# Изоляция: собственный проект nulltrace-test-upg-*, порты 127.0.0.1:18000/18080, собственный volume. Рабочие проекты
# nulltrace и nulltrace-v02dev, их тома и образы не изменяются; входные файлы только читаются.
#
# Порядок: v0.1.0 с копией данных → настоящие BLACK_BOX и GRAY_BOX в лаборатории v0.1.0 (секреты — временные, в
# каталоге проверки) и сравнение diff/1 → снимок API и отчётов → резервная копия средствами v0.1.0 →
# обновление (миграции до 0006) → все поля v0.1.0 прежние → образ v0.1.0 на новой схеме отказывает → откат
# восстановлением копии в новый volume → снимок совпадает → понижение схемы при данных v0.2.0 отказывает, данные целы.
set -euo pipefail
OLD_DB="$(readlink -f "${1:?укажите копию БД v0.1.0}")"
NEW_DB="$(readlink -f "${2:?укажите копию БД с результатами веб-аудитов v0.2.0}")"
NEW_BACKEND="${NEW_BACKEND:-nulltrace-backend:v02dev}"
NEW_FRONTEND="${NEW_FRONTEND:-nulltrace-frontend:v02dev}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
P="nulltrace-test-upg-$$-${RANDOM}"
W="$(mktemp -d)"
INPUTS="$(sha256sum "${OLD_DB}" "${NEW_DB}")"
API="http://127.0.0.1:18080/api"
FAILED=0
ok() { echo "OK:   $*"; }
fail() { echo "FAIL: $*"; FAILED=$((FAILED + 1)); }
check() { if [ "$1" = "$2" ]; then ok "$3 ($1)"; else fail "$3: ожидалось «$2», получено «$1»"; fi; }

mkdir -p "${W}/old" "${W}/bak"
if [ -n "${OLD_SRC:-}" ]; then tar -xf "${OLD_SRC}" -C "${W}/old"; else git -C "${ROOT}" archive v0.1.0 | tar -x -C "${W}/old"; fi
cat >"${W}/new.yaml" <<YAML
services:
  migrate: {image: "${NEW_BACKEND}"}
  backend: {image: "${NEW_BACKEND}"}
  frontend: {image: "${NEW_FRONTEND}"}
YAML
OLD=(docker compose --progress quiet -p "${P}" -f "${W}/old/compose.yaml" -f "${W}/old/compose.test.yaml")
NEW=(docker compose --progress quiet -p "${P}" -f "${ROOT}/compose.yaml" -f "${ROOT}/compose.test.yaml" -f "${W}/new.yaml")
LAB=(docker compose --progress quiet -p "${P}" -f "${W}/old/compose.yaml" -f "${W}/old/compose.lab.yaml" -f "${W}/old/compose.test.yaml")
UP=(up --detach --wait --wait-timeout 300 --no-build --pull never)
cleanup() {
  "${NEW[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
  docker volume ls -q --filter "label=com.docker.compose.project=${P}" | xargs -r docker volume rm >/dev/null 2>&1 || true
  rm -rf "${W}"
  [ -z "$(docker ps -aq --filter "label=com.docker.compose.project=${P}")$(docker volume ls -q --filter "label=com.docker.compose.project=${P}")" ] \
    || echo "ВНИМАНИЕ: остались ресурсы проекта ${P}"
}
trap cleanup EXIT

py_new() { docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 0 \
  -v "${W}:/w" -e PYTHONDONTWRITEBYTECODE=1 --tmpfs /tmp --entrypoint python "${NEW_BACKEND}" "$@"; }
revision() { "$@" exec -T backend python -c "import sqlite3;print(sqlite3.connect('file:/data/nulltrace.db?mode=ro',uri=True).execute('select version_num from alembic_version').fetchone()[0])"; }

snapshot() {  # файл: всё, что v0.1.0 отдаёт по истории (аудиты, результаты, сравнения, отчёты JSON)
  python3 -I - "${API}" "$1" <<'PY'
import json, sys, urllib.request
api, out = sys.argv[1:]
def get(p):
    with urllib.request.urlopen(api + p, timeout=60) as r:
        return r.read()
j = lambda p: json.loads(get(p))
d = {"targets": j("/v1/targets?limit=100"), "audits": j("/v1/audits?limit=100"), "comparisons": j("/v1/comparisons?limit=100")}
for a in d["audits"]["items"]:
    base = f"/v1/audits/{a['id']}"
    d[base] = j(base)
    if a["status"] == "COMPLETED":
        for s in ("summary", "endpoints?limit=100", "findings?limit=100", "report?format=json"):
            d[f"{base}/{s}"] = j(f"{base}/{s}")
        assert get(f"{base}/report?format=pdf")[:4] == b"%PDF" and b"<html" in get(f"{base}/report?format=html")
for c in d["comparisons"]["items"]:
    base = f"/v1/comparisons/{c['id']}"
    for s in ("", "/endpoints?limit=100", "/findings?limit=100", "/report?format=json"):
        d[base + s] = j(base + s)
json.dump(d, open(out, "w"), sort_keys=True)
print(f"targets={d['targets']['total']} audits={d['audits']['total']} comparisons={d['comparisons']['total']} docs={len(d)}")
PY
}
compare() {  # старый, новый: все поля старого есть в новом с тем же значением; печатает добавленные поля
  python3 -I - "$1" "$2" <<'PY'
import json, sys
a, b = (json.load(open(p)) for p in sys.argv[1:])
bad, added = [], set()
def walk(x, y, path):
    if path.endswith((".generated_at", ".versions.platform")):  # время выпуска отчёта и версия программы
        return
    if isinstance(x, dict) and isinstance(y, dict):
        added.update(y.keys() - x.keys())
        for k in x:
            walk(x[k], y[k], f"{path}.{k}") if k in y else bad.append(f"{path}.{k}: нет")
    elif isinstance(x, list) and isinstance(y, list) and len(x) == len(y):
        for i, (p, q) in enumerate(zip(x, y)):
            walk(p, q, f"{path}[]")
    elif x != y:
        bad.append(f"{path}: {x!r} -> {y!r}")
walk(a, b, "")
print("\n".join(bad[:10]) if bad else "совпадает", "| добавлены:", ", ".join(sorted(added)) or "нет")
sys.exit(bool(bad))
PY
}

echo "## 1. v0.1.0 с копией данных"
"${OLD[@]}" "${UP[@]}" >/dev/null
(cd "${W}/old" && PROJECT="${P}" COMPOSE_FILES="compose.yaml compose.test.yaml" bash scripts/db-restore.sh "${OLD_DB}" "${W}/bak") >"${W}/r1.log" 2>&1 \
  && ok "копия данных восстановлена средствами v0.1.0" || { fail "восстановление копии"; cat "${W}/r1.log"; exit 1; }
check "$(revision "${OLD[@]}")" 0003 "ревизия схемы v0.1.0"
(cd "${W}/old" && bash lab/scripts/generate-lab-secrets.sh >/dev/null)
"${LAB[@]}" "${UP[@]}" >/dev/null
python3 -I - "${API}" <<'PY' && ok "аудиты и сравнение созданы v0.1.0" || { fail "аудиты v0.1.0"; exit 1; }
import json, sys, time, urllib.request
api = sys.argv[1]
def call(method, path, body=None):
    req = urllib.request.Request(api + path, None if body is None else json.dumps(body).encode(), method=method,
                                 headers={"Content-Type": "application/json", "Origin": "http://127.0.0.1:8080"})
    return json.load(urllib.request.urlopen(req, timeout=30))
target = call("POST", "/v1/targets", {"name": "Проверка обновления", "lab_profile_id": "training-lab-v1"})["id"]
ids = []
for mode in ("BLACK_BOX", "GRAY_BOX"):
    a = call("POST", "/v1/audits", {"target_id": target, "mode": mode})["id"]
    call("POST", f"/v1/audits/{a}/start")
    for _ in range(240):
        st = call("GET", f"/v1/audits/{a}")["status"]
        if st not in ("QUEUED", "RUNNING"):
            break
        time.sleep(1)
    print(f"      {mode}: {st}")
    if st != "COMPLETED":
        sys.exit(1)
    ids.append(a)
c = call("POST", "/v1/comparisons", {"baseline_audit_id": ids[0], "candidate_audit_id": ids[1]})
print("      сравнение:", c["algorithm_version"])
PY
"${LAB[@]}" down >/dev/null
"${OLD[@]}" "${UP[@]}" >/dev/null
echo "      $(snapshot "${W}/before.json")"

echo "## 2. Резервная копия средствами v0.1.0"
(cd "${W}/old" && PROJECT="${P}" COMPOSE_FILES="compose.yaml compose.test.yaml" bash scripts/db-backup.sh "${W}/bak") >"${W}/b.log" 2>&1 \
  && ok "$(grep 'копия создана' "${W}/b.log")" || { fail "резервная копия"; cat "${W}/b.log"; exit 1; }
BACKUP="$(ls "${W}"/bak/nulltrace-2*.db)"
SHA="$(sha256sum "${BACKUP}" | cut -d' ' -f1)"

echo "## 3. Обновление до v0.2.0"
"${OLD[@]}" down >/dev/null
"${NEW[@]}" "${UP[@]}" >/dev/null && ok "стек v0.2.0 запущен на данных v0.1.0" || { fail "запуск v0.2.0"; "${NEW[@]}" logs migrate | tail; exit 1; }
check "$(revision "${NEW[@]}")" 0006 "ревизия схемы после миграций"
echo "      $(snapshot "${W}/after.json")"
if out="$(compare "${W}/before.json" "${W}/after.json")"; then ok "аудиты norm/1, сравнения diff/1 и отчёты report/1: ${out}"; else fail "данные v0.1.0 изменились: ${out}"; fi
check "$(python3 -I -c 'import json,sys
d=json.load(open(sys.argv[1])); v={(k.split("/")[2],r["schema_version"],r["versions"]["normalization"],r["versions"].get("comparison_algorithm")) for k,r in d.items() if "report" in k}
print("; ".join(sorted(" ".join(str(x) for x in t if x) for t in v)))' "${W}/after.json")" \
  "audits nulltrace-report/1 nulltrace-norm/1; comparisons nulltrace-report/1 nulltrace-norm/1 nulltrace-diff/1" "форматы исторических отчётов"

echo "## 4. Образ v0.1.0 на обновлённой схеме"
"${NEW[@]}" down >/dev/null
if "${OLD[@]}" "${UP[@]}" >/dev/null 2>&1; then fail "v0.1.0 запустилась на схеме 0006"; else ok "v0.1.0 на схеме 0006 не запускается"; fi
"${OLD[@]}" logs migrate 2>&1 | grep -oE "Can't locate revision.*|неизвестн.*|ревизи.*" | tail -n 1 | sed 's/^/      /' || true
"${OLD[@]}" down >/dev/null 2>&1

echo "## 5. Откат: копия v0.1.0 в новый volume (том v0.2.0 сохраняется отдельно)"
docker volume create "${P}_keep" --label "com.docker.compose.project=${P}" >/dev/null
docker run --rm --network none --user 0 -v "${P}_data:/a:ro" -v "${P}_keep:/b" --entrypoint cp "${NEW_BACKEND}" /a/nulltrace.db /b/ && ok "данные v0.2.0 отложены"
"${OLD[@]}" down --volumes >/dev/null 2>&1
docker volume inspect "${P}_keep" >/dev/null 2>&1 && ok "отложенный том цел"
"${OLD[@]}" "${UP[@]}" >/dev/null
(cd "${W}/old" && PROJECT="${P}" COMPOSE_FILES="compose.yaml compose.test.yaml" bash scripts/db-restore.sh "${BACKUP}" "${W}/bak") >"${W}/r3.log" 2>&1 \
  && ok "копия восстановлена, v0.1.0 работает" || { fail "откат"; cat "${W}/r3.log"; }
check "$(revision "${OLD[@]}")" 0003 "ревизия схемы после отката"
snapshot "${W}/rolled.json" >/dev/null
if out="$(compare "${W}/before.json" "${W}/rolled.json")"; then ok "после отката: ${out}"; else fail "после отката: ${out}"; fi
check "$(sha256sum "${BACKUP}" | cut -d' ' -f1)" "${SHA}" "резервная копия не изменилась"
"${OLD[@]}" down --volumes >/dev/null 2>&1

echo "## 6. Понижение схемы при данных v0.2.0"
cp "${NEW_DB}" "${W}/web.db"
py_new - <<'PY' && ok "понижение отклонено, данные целы" || fail "понижение схемы"
import sqlite3, sys
from alembic import command
from nulltrace.config import sqlite_url_for
from nulltrace.db import migrate
from pathlib import Path
p = Path("/w/web.db")
def counts():
    c = sqlite3.connect(p)
    r = {t: c.execute(f'select count(*) from "{t}"').fetchone()[0] for (t,) in c.execute("select name from sqlite_master where type='table'")}
    r["rev"] = c.execute("select version_num from alembic_version").fetchone()[0]
    r["ok"] = c.execute("pragma integrity_check").fetchone()[0]
    c.close()
    return r
before = counts()
cfg = migrate.alembic_config(sqlite_url_for(p))
for target in ("0005", "0004", "0003"):
    try:
        command.downgrade(cfg, target)
    except Exception as e:
        print(f"      {target}: отказ — {str(e).splitlines()[0][:120]}")
    else:
        sys.exit(f"      {target}: понижение выполнено")
    if counts() != before:
        sys.exit(f"      {target}: данные изменились")
print("      web_session_outcome:", before["web_session_outcome"], "снимков:", before["web_observation_snapshot"], "ревизия", before["rev"])
PY
check "$(sha256sum "${OLD_DB}" "${NEW_DB}")" "${INPUTS}" "входные файлы не изменены"

echo "UPGRADE-CHECK: $([ "${FAILED}" -eq 0 ] && echo ПРОЙДЕН || echo "ПРОВАЛ (${FAILED})")"
[ "${FAILED}" -eq 0 ]
