#!/usr/bin/env bash
# T-020 §17: работа без внешней сети после предварительной загрузки и сборки образов.
#
# Отдельный Compose project (nulltrace-offline-*) с compose.offline.yaml: все сети internal (нет маршрута по
# умолчанию ни в одном контейнере), порты на хосте не публикуются, `up --pull never --no-build` — используются
# только уже имеющиеся образы. Сценарий §16 (BLACK_BOX → GRAY_BOX → сравнение, отчёты HTML/JSON/PDF) выполняется
# изнутри контейнера backend по адресу http://backend:8000; Dashboard проверяется через http://frontend:8080.
# Сеть машины не отключается. Скрипт удаляет только ресурсы своего проекта.
#
# Предусловия: образы собраны (`docker compose -f compose.yaml -f compose.lab.yaml build`), секреты лаборатории
# созданы (lab/scripts/generate-lab-secrets.sh). Запуск из корня репозитория.
set -euo pipefail
shopt -s inherit_errexit

PROJECT="nulltrace-offline-$(date +%Y%m%d%H%M%S)-$$"
dc() { docker compose --progress quiet -p "${PROJECT}" -f compose.yaml -f compose.lab.yaml -f compose.offline.yaml "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
ok()   { echo "OK:   $*"; }

[ -z "$(docker ps -aq --filter "label=com.docker.compose.project=${PROJECT}")" ] || fail "проект ${PROJECT} уже существует"
cleanup() { dc down --volumes --remove-orphans >/dev/null 2>&1 || true; }
trap cleanup EXIT

dc up --detach --wait --wait-timeout 300 --pull never --no-build || fail "запуск без загрузки и сборки образов не удался"
ok "стек запущен из локальных образов (--pull never --no-build), проект ${PROJECT}"

for svc in backend frontend lab-runner training-app zap; do
  c="$(dc ps -q "${svc}")"
  [ -z "$(docker inspect -f '{{json .HostConfig.PortBindings}}' "${c}" | tr -d '{}')" ] || fail "${svc}: порты опубликованы"
  routes="$(docker exec "${c}" sh -c 'awk "NR>1 && \$2==\"00000000\"" /proc/net/route | wc -l')"
  [ "${routes}" = "0" ] || fail "${svc}: есть маршрут по умолчанию"
done
for n in app lab; do
  [ "$(docker network inspect -f '{{.Internal}}' "${PROJECT}_${n}")" = true ] || fail "сеть ${n} не internal"
done
ok "все сети internal, маршрута по умолчанию нет ни в одном контейнере, портов на хосте нет"

dc exec -T backend python - <<'PY' || fail "сценарий без внешней сети не прошёл"
import json, time, urllib.request

BASE, HDR = "http://backend:8000", {"Origin": "http://127.0.0.1:8080", "Content-Type": "application/json"}
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def call(method, path, body=None, expect=200):
    req = urllib.request.Request(BASE + path, method=method, headers=HDR,
                                 data=None if body is None else json.dumps(body).encode())
    try:
        r = opener.open(req, timeout=60)
        code, data = r.status, r.read()
    except urllib.error.HTTPError as e:
        code, data = e.code, e.read()
    assert code == expect, (method, path, code)
    return data

def audit(target, mode):
    a = json.loads(call("POST", "/v1/audits", {"target_id": target, "mode": mode}, 201))["id"]
    call("POST", f"/v1/audits/{a}/start", expect=202)
    for _ in range(300):
        s = json.loads(call("GET", f"/v1/audits/{a}"))
        if s["status"] in ("COMPLETED", "FAILED", "CANCELLED"):
            break
        time.sleep(1)
    assert s["status"] == "COMPLETED", (mode, s["status"], s.get("error_code"))
    m = json.loads(call("GET", f"/v1/audits/{a}/summary"))
    return a, (m["http_observations"], m["unique_endpoints"], m["unique_endpoints_by_class"]["SUCCESS"], m["findings"])

t = json.loads(call("POST", "/v1/targets", {"name": "Офлайн-проверка", "lab_profile_id": "training-lab-v1"}, 201))["id"]
b, mb = audit(t, "BLACK_BOX")
g, mg = audit(t, "GRAY_BOX")
c = json.loads(call("POST", "/v1/comparisons", {"baseline_audit_id": b, "candidate_audit_id": g}, 201))
e, f = c["endpoints"]["unique"], c["findings"]["findings"]
got = (mb, mg, e["common_count"], e["candidate_only_count"], round(e["jaccard_similarity"], 6),
       f["common_count"], f["candidate_only_count"], round(f["jaccard_similarity"], 6), c["findings"]["common_changed"])
want = ((8, 8, 4, 17), (12, 11, 9, 28), 8, 3, 0.727273, 17, 11, 0.607143, 4)
print("      метрики:", got)
assert got == want, got
sizes = []
for kind, oid in (("audits", g), ("comparisons", c["id"])):
    for fmt in ("html", "json", "pdf"):
        sizes.append(len(call("GET", f"/v1/{kind}/{oid}/report?format={fmt}")))
assert all(n > 1000 for n in sizes), sizes
page = opener.open(urllib.request.Request("http://frontend:8080/"), timeout=10).read().decode()
assert '<div id="root"></div>' in page
print("      отчёты HTML/JSON/PDF (аудит, сравнение), байт:", sizes, "; Dashboard через nginx: 200")
PY
ok "без внешней сети: BLACK_BOX 8/8/4/17, GRAY_BOX 12/11/9/28, сравнение совпало с эталоном; отчёты и Dashboard работают"
echo "Офлайн-проверка: ПРОЙДЕНА"
