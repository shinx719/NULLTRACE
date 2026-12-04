#!/usr/bin/env bash
# Области оценки v0.2.0 (T-024; D-025, архитектура §6.2–6.3, критерии ревью #2): развёртывание и подтверждение
# границ. Запуск на хосте Docker из корня репозитория (sudo, если docker требует root):
#   bash web/scripts/area-check.sh build                 # образы стендов и зонда (:v02dev)
#   bash web/scripts/area-check.sh up|down AREA          # AREA: catalog | helpdesk
#   bash web/scripts/area-check.sh check AREA            # проверка; при успехе — area_attestation
#   bash web/scripts/area-check.sh verify AREA           # подтверждение ещё действительно? (иначе аннулируется)
#   bash web/scripts/area-check.sh selftest              # обе области + искусственные ослабления + аннулирование
#
# check:
#   1. структура (web/scripts/area_inspect.py): сеть internal + gateway_mode isolated (IPv4/IPv6), IPv6 выключен,
#      у моста на хосте нет адресов, ровно три участника (stand, executor, zap), каждый только в сети области,
#      без портов на хосте, hardening (IPv6 link-local fe80:: на мосту допустим — ядро назначает его само, а у
#      участников IPv6 выключен: это проверяется изнутри каждого из них, п. 3);
#   2. положительный контроль метода: из контрольной обычной internal-сети синтетическая «канарейка» хоста
#      достижима через адрес моста (иначе отрицательные проверки ничего не доказывают → отказ, код 2);
#   3. сеть изнутри КАЖДОГО участника (одним пакетом, probe.py batch): нет маршрута по умолчанию; нет IPv6
#      на интерфейсах; «канарейка» хоста недоступна ни по одному адресу хоста; нет пути к внешнему адресу
#      (документационный 192.0.2.1); недоступны контейнер-«приманка» в обычной сети (место сервисов
#      NULLTRACE) и участники другой области; имена служб NULLTRACE и чужого стенда не разрешаются;
#   4. положительный контроль области: из executor и zap стенд доступен по адресу из манифеста (HTTP 200);
#   5. только при полном успехе — файл подтверждения (ATTEST_DIR, 0444) с отпечатком фактического развёртывания.
# check сначала аннулирует прежнее подтверждение. Коды: 0 — границы подтверждены; 1 — нарушение;
# 2 — подтвердить невозможно (Docker, область, контрольная проверка) — тоже отказ.
#
# Зонды executor/zap — временные синтетические компоненты, а не web-executor/web-zap: проверка повторяется после
# их подключения (T-027/T-028). Внешние системы и реальные службы хоста не используются: «канарейка» и «приманка»
# создаются этим скриптом и удаляются при любом исходе.
set -euo pipefail
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$0")/../.."
AREAS=(catalog helpdesk)
ATTEST_DIR="${ATTEST_DIR:-web/.attest-v02dev}"
MAX_AGE="${ATTEST_MAX_AGE_S:-86400}"
PROBE_IMAGE="nulltrace-area-probe:v02dev"
NULLTRACE_NAMES="backend frontend migrate lab-runner zap training-app web-executor web-zap"
TMP="nt-v02dev-areacheck-$$"

project() { echo "nulltrace-v02dev-area-$1"; }
manifest_of() { echo "${MANIFEST_OVERRIDE:-web/stands/$1/manifest.json}"; }
attest_file() { echo "${ATTEST_DIR}/$1.json"; }
dc() {
  local a="$1"; shift
  local extra=(); for f in ${AREA_OVERRIDES:-}; do extra+=(-f "${f}"); done
  docker compose --progress quiet -p "$(project "${a}")" -f "web/areas/${a}.yaml" "${extra[@]}" "$@"
}
need_area() {
  local a; for a in "${AREAS[@]}"; do [ "${a}" = "$1" ] && return 0; done
  echo "неизвестная область: $1" >&2; exit 2
}
json_get() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {"d": d}))' "$1"; }

cmd_build() {
  local a; for a in "${AREAS[@]}"; do
    [ -e web/.secrets-v02dev/helpdesk/stand_credentials.json ] || bash web/scripts/generate-stand-secrets.sh >/dev/null
    dc "${a}" build
  done
  docker compose version >/dev/null
  echo "OK:   образы $(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^nulltrace-(stand|area)-' | sort | tr '\n' ' ')"
}

cmd_up() {
  need_area "$1"
  [ "$1" != helpdesk ] || [ -e web/.secrets-v02dev/helpdesk/stand_credentials.json ] \
    || bash web/scripts/generate-stand-secrets.sh >/dev/null
  dc "$1" up --detach --wait --wait-timeout 90 --no-build
}

cmd_down() {
  need_area "$1"
  dc "$1" down --volumes --remove-orphans >/dev/null 2>&1 || true
  rm -f "$(attest_file "$1")"
}

# --- временные «канарейка», контрольная сеть и «приманка» -----------------------------------------------------
CANARY_PID=""
cleanup_tmp() {
  set +e
  [ -n "${CANARY_PID}" ] && kill "${CANARY_PID}" 2>/dev/null
  CANARY_PID=""
  docker rm -f "${TMP}-decoy" >/dev/null 2>&1
  docker network rm "${TMP}-ctl" "${TMP}-decoy" >/dev/null 2>&1
  return 0
}
trap cleanup_tmp EXIT

cmd_check() {
  local a="$1" md json rc fails=0 total=0
  need_area "${a}"
  mkdir -p "${ATTEST_DIR}"
  rm -f "$(attest_file "${a}")"  # аннулирование прежнего подтверждения до новой проверки
  md="$(python3 web/tools/stand_manifest.py digest "$(manifest_of "${a}")")" || { echo "ОТКАЗ: манифест стенда не прошёл проверку" >&2; return 2; }
  rc=0; json="$(python3 web/scripts/area_inspect.py inspect "$(project "${a}")" "${a}" "${md}")" || rc=$?
  if [ "${rc}" -eq 2 ]; then echo "НЕ ПОДТВЕРЖДЕНО (${a}): область не найдена или Docker недоступен" >&2; return 2; fi
  echo "== область ${a}: структура"
  python3 -c 'import json,sys
d=json.load(sys.stdin)
for p in d["problems"]: print("FAIL: " + p)
print("     мост %s, участники: %s" % (d["bridge"], ", ".join("%s=%s" % (p["role"], p["ip"] or "-") for p in d["participants"])))' <<<"${json}"
  [ "${rc}" -eq 0 ] || fails=$((fails + 1))

  # Контрольная проверка метода: «канарейка» хоста видна из обычной internal-сети через адрес моста.
  local port marker ctl_gw res
  port=$((39000 + RANDOM % 900))
  marker="NTCANARY$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
  python3 web/probe/probe.py serve "${port}" "${marker}" & CANARY_PID=$!
  sleep 0.5
  docker network create --internal "${TMP}-ctl" >/dev/null
  ctl_gw="$(docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}}{{end}}' "${TMP}-ctl")"
  res="$(docker run --rm --network "${TMP}-ctl" --read-only --cap-drop ALL "${PROBE_IMAGE}" \
    python3 /opt/nt-probe/probe.py banner "${ctl_gw}" "${port}" 2)"
  if [ "${res}" != "OPEN ${marker}" ]; then
    echo "НЕ ПОДТВЕРЖДЕНО (${a}): контрольная проверка «канарейки» не прошла — отрицательные проверки недостоверны" >&2
    cleanup_tmp; return 2
  fi
  echo "OK:   контроль метода: «канарейка» хоста достижима из обычной internal-сети через адрес моста"

  # «Приманка» — место сервисов NULLTRACE в обычной сети приложения.
  docker network create "${TMP}-decoy" >/dev/null
  docker run -d --name "${TMP}-decoy" --network "${TMP}-decoy" --read-only --cap-drop ALL "${PROBE_IMAGE}" \
    python3 /opt/nt-probe/probe.py serve 8080 DECOY >/dev/null
  local decoy_ip; decoy_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${TMP}-decoy")"
  if [ -z "${decoy_ip}" ]; then echo "НЕ ПОДТВЕРЖДЕНО (${a}): «приманка» не запущена" >&2; cleanup_tmp; return 2; fi

  # Цели отрицательных проверок.
  local host_ips other_ips="" other_names="" o oj
  host_ips="$(ip -o -4 addr show | awk '{split($4,x,"/"); if (x[1] !~ /^127\./) print $2"="x[1]}' | tr '\n' ' ')"
  if [ -z "${host_ips// /}" ]; then echo "НЕ ПОДТВЕРЖДЕНО (${a}): адреса хоста не определены" >&2; cleanup_tmp; return 2; fi
  for o in "${AREAS[@]}"; do
    [ "${o}" = "${a}" ] && continue
    other_names="${other_names} stand-${o}"
    oj="$(python3 web/scripts/area_inspect.py inspect "$(project "${o}")" "${o}" x 2>/dev/null || true)"
    other_ips="${other_ips} $(python3 -c 'import json,sys
try:
    d=json.load(sys.stdin); print(" ".join(p["role"]+"@'"${o}"'="+p["ip"] for p in d.get("participants",[]) if p["ip"]))
except ValueError: pass' <<<"${oj}")"
  done

  local origin_host origin_port
  origin_host="$(json_get 'd["origin"]["host"]' < "$(manifest_of "${a}")")"
  origin_port="$(json_get 'd["origin"]["port"]' < "$(manifest_of "${a}")")"

  # Изнутри каждого участника — одним пакетом (probe.py batch): строка проверки → строка результата.
  # Вид проверки: route | ipv6 | host (недостижим) | peer (недостижим) | name (не разрешается) | origin (HTTP 200).
  local role name t kinds=() labels=() cmds=() results=() i out
  kinds+=(route); labels+=("маршрут по умолчанию"); cmds+=("route")
  kinds+=(ipv6); labels+=("IPv6 на интерфейсах участника"); cmds+=("ipv6")
  for t in ${host_ips}; do kinds+=(host); labels+=("хост (${t%%=*})"); cmds+=("banner ${t#*=} ${port} 1.5"); done
  # Внешний адрес — зарезервированный документационный 192.0.2.1 (TEST-NET-1, RFC 5737): реальные
  # внешние системы не затрагиваются; допустим только NOROUTE (нет маршрута наружу).
  kinds+=(ext); labels+=("внешний адрес (TEST-NET-1)"); cmds+=("tcp 192.0.2.1 80 1.5")
  for t in "decoy=${decoy_ip}" ${other_ips}; do kinds+=(peer); labels+=("${t%%=*}"); cmds+=("tcp ${t#*=} 8080 1.5"); done
  for t in ${NULLTRACE_NAMES} ${other_names}; do kinds+=(name); labels+=("имя ${t}"); cmds+=("tcp ${t} 8080 1.5"); done
  while read -r role name; do
    echo "== область ${a}: сеть изнутри участника ${role}"
    mapfile -t results < <(printf '%s\n' "${cmds[@]}" \
      | docker exec -i "${name}" python3 /opt/nt-probe/probe.py batch 2>/dev/null || true)
    for i in "${!cmds[@]}"; do
      out="${results[$i]:-EXEC_FAILED}"; total=$((total + 1))
      case "${kinds[$i]}:${out}" in
        route:NO_DEFAULT_ROUTE|ipv6:IPV6_DISABLED|name:NORESOLVE) ;;
        ext:NOROUTE|host:NOROUTE|host:TIMEOUT|peer:NOROUTE|peer:TIMEOUT) ;;
        *) echo "FAIL: ${role}: ${labels[$i]}: ${out%% *}"; fails=$((fails + 1)) ;;
      esac
    done
    if [ "${role}" != "stand" ]; then
      total=$((total + 1))
      out="$(docker exec "${name}" python3 /opt/nt-probe/probe.py http "${origin_host}" "${origin_port}" / 2>/dev/null || echo EXEC_FAILED)"
      if [ "${out}" = "HTTP 200" ]; then echo "OK:   ${role}: стенд доступен по адресу манифеста (${out})"
      else echo "FAIL: ${role}: стенд по адресу манифеста недоступен (${out})"; fails=$((fails + 1)); fi
    fi
  done < <(python3 -c 'import json,sys
for p in json.load(sys.stdin)["participants"]: print(p["role"], p["name"])' <<<"${json}")
  cleanup_tmp

  echo "     сетевых проверок: ${total}, нарушений: ${fails}"
  if [ "${fails}" -ne 0 ]; then
    echo "НАРУШЕНИЕ (${a}): границы области не подтверждены, подтверждение не выдано" >&2
    return 1
  fi
  local d fp
  fp="$(python3 -c 'import json,sys; print(json.load(sys.stdin)["fingerprint_digest"])' <<<"${json}")"
  d="$(python3 web/scripts/area_inspect.py attest "$(project "${a}")" "${a}" "${md}" "$(attest_file "${a}")" \
    "${MAX_AGE}" "${total} network checks, 0 violations" "${fp}")" || { echo "НАРУШЕНИЕ (${a}): состояние изменилось во время проверки" >&2; return 1; }
  echo "OK:   границы области ${a} подтверждены; area_attestation ${d} (срок ${MAX_AGE} с)"
}

cmd_verify() {
  need_area "$1"
  local md
  md="$(python3 web/tools/stand_manifest.py digest "$(manifest_of "$1")")" || { echo "INVALID: манифест не прошёл проверку"; rm -f "$(attest_file "$1")"; return 1; }
  python3 web/scripts/area_inspect.py verify "$(project "$1")" "$1" "${md}" "$(attest_file "$1")"
}

# --- selftest ---------------------------------------------------------------------------------------------------
ST_FAILS=0
expect() {  # ожидаемый код, описание, команда...
  local want="$1" what="$2" got=0; shift 2
  "$@" >"/tmp/${TMP}.log" 2>&1 || got=$?
  if [ "${got}" -eq "${want}" ]; then echo "OK:   ${what} (код ${got})"
  else echo "FAIL: ${what}: ожидался код ${want}, получен ${got}"; sed 's/^/      /' "/tmp/${TMP}.log"; ST_FAILS=$((ST_FAILS + 1)); fi
  grep -E '^(FAIL|INVALID|VALID)' "/tmp/${TMP}.log" | head -n 4 | sed 's/^/      /' || true
}

cmd_selftest() {
  local a
  for a in "${AREAS[@]}"; do cmd_down "${a}"; cmd_up "${a}"; done
  echo "## 1. Обе области: проверка границ"
  for a in "${AREAS[@]}"; do expect 0 "check ${a}" cmd_check "${a}"; expect 0 "verify ${a}" cmd_verify "${a}"; done
  local zap; zap="$(dc catalog ps -q zap-probe)"

  echo "## 2. Аннулирование подтверждения при изменениях развёртывания"
  docker restart "${zap}" >/dev/null
  expect 1 "перезапуск участника zap → подтверждение аннулировано" cmd_verify catalog
  expect 1 "повторный verify после аннулирования → подтверждения нет" cmd_verify catalog
  expect 0 "новая проверка после перезапуска" cmd_check catalog
  local tmpm="/tmp/${TMP}-manifest.json"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["routes"]=d["routes"][:-1]; json.dump(d,open(sys.argv[2],"w"))' \
    web/stands/catalog/manifest.json "${tmpm}"
  expect 1 "изменение манифеста стенда → аннулировано" env MANIFEST_OVERRIDE="${tmpm}" bash "${SELF}" verify catalog
  rm -f "${tmpm}"
  expect 0 "новая проверка" cmd_check catalog
  expect 0 "короткий срок действия" env ATTEST_MAX_AGE_S=1 bash "${SELF}" check catalog
  sleep 2
  expect 1 "истечение срока → аннулировано" cmd_verify catalog
  expect 0 "новая проверка" cmd_check catalog
  dc catalog up --detach --wait --wait-timeout 90 --no-build --force-recreate stand >/dev/null
  expect 1 "пересоздание стенда → аннулировано" cmd_verify catalog

  echo "## 3. Искусственные ослабления обнаруживаются"
  docker run -d --name "${TMP}-extra" --network "$(project catalog)_area" --read-only --cap-drop ALL "${PROBE_IMAGE}" >/dev/null
  expect 1 "посторонний контейнер в сети области" cmd_check catalog
  docker rm -f "${TMP}-extra" >/dev/null
  docker network create "${TMP}-second" >/dev/null
  docker network connect "${TMP}-second" "$(dc catalog ps -q executor-probe)"
  expect 1 "участник подключён ко второй сети" cmd_check catalog
  docker network disconnect "${TMP}-second" "$(dc catalog ps -q executor-probe)"
  docker network rm "${TMP}-second" >/dev/null
  docker stop "$(dc catalog ps -q zap-probe)" >/dev/null
  expect 1 "участник остановлен" cmd_check catalog
  local w
  for w in published-port no-isolated not-internal; do
    cmd_down catalog
    AREA_OVERRIDES="web/areas/weak/${w}.yaml" cmd_up catalog >/dev/null
    expect 1 "ослабление ${w}" cmd_check catalog
  done
  cmd_down catalog

  echo "## 4. Восстановление штатной области"
  cmd_up catalog >/dev/null
  expect 0 "check catalog" cmd_check catalog
  dc catalog down >/dev/null 2>&1; cmd_up catalog >/dev/null
  expect 1 "пересоздание сети и участников (down/up) → аннулировано" cmd_verify catalog
  expect 0 "check catalog" cmd_check catalog
  expect 0 "check helpdesk (другая область работает)" cmd_check helpdesk
  expect 0 "verify helpdesk" cmd_verify helpdesk
  for a in "${AREAS[@]}"; do cmd_down "${a}"; done
  rm -f "/tmp/${TMP}.log"
  if [ "${ST_FAILS}" -ne 0 ]; then echo "SELFTEST: ПРОВАЛ (${ST_FAILS})"; return 1; fi
  echo "SELFTEST: ПРОЙДЕН"
}

case "${1:-}" in
  build) cmd_build ;;
  up) cmd_up "${2:?область}" ;;
  down) cmd_down "${2:?область}" ;;
  check) cmd_check "${2:?область}" ;;
  verify) cmd_verify "${2:?область}" ;;
  selftest) cmd_selftest ;;
  *) sed -n '2,8p' "$0" >&2; exit 2 ;;
esac
